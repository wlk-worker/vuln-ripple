#pragma once

#include <array>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <iomanip>
#include <mutex>
#include <random>
#include <sstream>
#include <string>
#include <unordered_map>
#include <vector>

struct AuthSession {
    int user_id = 0;
    std::string username;
    std::string role;
    std::string token;
};

namespace detail {

inline uint32_t sha256_rotr(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32 - n));
}

inline std::string sha256_digest_hex(const std::string& input) {
    static constexpr std::array<uint32_t, 64> K = {
        0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
        0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
        0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
        0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
        0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
        0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
        0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
        0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
        0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
        0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
        0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
        0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
        0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
        0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
        0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
        0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
    };

    std::array<uint32_t, 8> H = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
    };

    const uint64_t bit_len = static_cast<uint64_t>(input.size()) * 8ULL;
    std::vector<uint8_t> msg(input.begin(), input.end());
    msg.push_back(0x80u);
    while ((msg.size() % 64) != 56) {
        msg.push_back(0x00u);
    }
    for (int i = 7; i >= 0; --i) {
        msg.push_back(static_cast<uint8_t>((bit_len >> (i * 8)) & 0xFFu));
    }

    std::array<uint32_t, 64> w{};
    for (size_t offset = 0; offset < msg.size(); offset += 64) {
        for (size_t i = 0; i < 16; ++i) {
            const size_t j = offset + i * 4;
            w[i] = (static_cast<uint32_t>(msg[j]) << 24) |
                   (static_cast<uint32_t>(msg[j + 1]) << 16) |
                   (static_cast<uint32_t>(msg[j + 2]) << 8) |
                   (static_cast<uint32_t>(msg[j + 3]));
        }
        for (size_t i = 16; i < 64; ++i) {
            const uint32_t s0 = sha256_rotr(w[i - 15], 7) ^ sha256_rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
            const uint32_t s1 = sha256_rotr(w[i - 2], 17) ^ sha256_rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }

        uint32_t a = H[0], b = H[1], c = H[2], d = H[3];
        uint32_t e = H[4], f = H[5], g = H[6], h = H[7];

        for (size_t i = 0; i < 64; ++i) {
            const uint32_t S1 = sha256_rotr(e, 6) ^ sha256_rotr(e, 11) ^ sha256_rotr(e, 25);
            const uint32_t ch = (e & f) ^ ((~e) & g);
            const uint32_t temp1 = h + S1 + ch + K[i] + w[i];
            const uint32_t S0 = sha256_rotr(a, 2) ^ sha256_rotr(a, 13) ^ sha256_rotr(a, 22);
            const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            const uint32_t temp2 = S0 + maj;

            h = g;
            g = f;
            f = e;
            e = d + temp1;
            d = c;
            c = b;
            b = a;
            a = temp1 + temp2;
        }

        H[0] += a; H[1] += b; H[2] += c; H[3] += d;
        H[4] += e; H[5] += f; H[6] += g; H[7] += h;
    }

    std::ostringstream oss;
    oss << std::hex << std::setfill('0');
    for (uint32_t val : H) {
        oss << std::setw(8) << val;
    }
    return oss.str();
}

} // namespace detail

inline std::string sha256_hex(const std::string& input) {
    return detail::sha256_digest_hex(input);
}

inline std::string hash_password_salted(const std::string& plain, const std::string& salt = "vrsalt") {
    return salt + "$" + sha256_hex(salt + ":" + plain);
}

inline bool verify_password_salted(const std::string& plain, const std::string& stored_hash) {
    const size_t sep = stored_hash.find('$');
    if (sep == std::string::npos || sep == 0 || sep + 1 >= stored_hash.size()) {
        return false;
    }
    const std::string salt = stored_hash.substr(0, sep);
    const std::string recomputed = hash_password_salted(plain, salt);
    if (recomputed.size() != stored_hash.size()) {
        return false;
    }
    uint8_t diff = 0;
    for (size_t i = 0; i < recomputed.size(); ++i) {
        diff |= static_cast<uint8_t>(recomputed[i] ^ stored_hash[i]);
    }
    return diff == 0;
}

class SessionManager {
public:
    std::string create_session(int user_id, const std::string& username, const std::string& role) {
        std::lock_guard<std::mutex> lock(mu_);
        const auto now = std::chrono::high_resolution_clock::now().time_since_epoch().count();
        std::random_device rd;
        std::ostringstream seed_stream;
        seed_stream << user_id << ":" << username << ":" << role << ":" << now << ":"
                    << rd() << ":" << rd() << ":" << (++counter_);
        const std::string token = sha256_hex(seed_stream.str());
        AuthSession session;
        session.user_id = user_id;
        session.username = username;
        session.role = role;
        session.token = token;
        sessions_[token] = session;
        return token;
    }

    bool validate_token(const std::string& bearer_or_token, AuthSession* out_session) const {
        if (bearer_or_token.empty()) {
            return false;
        }
        std::string token = bearer_or_token;
        const std::string prefix = "Bearer ";
        if (token.size() > prefix.size() && token.compare(0, prefix.size(), prefix) == 0) {
            token = token.substr(prefix.size());
        }
        // Trim surrounding ASCII whitespace if any
        while (!token.empty() && (token.back() == ' ' || token.back() == '\t' || token.back() == '\r' || token.back() == '\n')) {
            token.pop_back();
        }
        size_t start = 0;
        while (start < token.size() && (token[start] == ' ' || token[start] == '\t')) {
            ++start;
        }
        if (start > 0) {
            token = token.substr(start);
        }
        if (token.empty()) {
            return false;
        }

        std::lock_guard<std::mutex> lock(mu_);
        const auto it = sessions_.find(token);
        if (it == sessions_.end()) {
            return false;
        }
        if (out_session) {
            *out_session = it->second;
        }
        return true;
    }

private:
    mutable std::mutex mu_;
    std::unordered_map<std::string, AuthSession> sessions_;
    uint64_t counter_ = 0;
};
