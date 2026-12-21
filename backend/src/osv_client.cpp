#include "osv_client.h"

#include "json.hpp"

#include <windows.h>
#include <winhttp.h>

#include <algorithm>
#include <cctype>
#include <cmath>
#include <map>
#include <set>
#include <sstream>
#include <utility>

namespace {

using json = nlohmann::json;

struct WinHttpHandle {
    HINTERNET handle = nullptr;
    explicit WinHttpHandle(HINTERNET h = nullptr) : handle(h) {}
    ~WinHttpHandle() {
        if (handle) {
            WinHttpCloseHandle(handle);
        }
    }
    WinHttpHandle(const WinHttpHandle&) = delete;
    WinHttpHandle& operator=(const WinHttpHandle&) = delete;
    operator HINTERNET() const { return handle; }
    explicit operator bool() const { return handle != nullptr; }
};

std::string trim_copy(const std::string& s) {
    size_t start = 0;
    while (start < s.size() && std::isspace(static_cast<unsigned char>(s[start]))) {
        ++start;
    }
    size_t end = s.size();
    while (end > start && std::isspace(static_cast<unsigned char>(s[end - 1]))) {
        --end;
    }
    return s.substr(start, end - start);
}

std::string to_lower_copy(std::string s) {
    for (char& ch : s) {
        ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    }
    return s;
}

std::string to_upper_copy(std::string s) {
    for (char& ch : s) {
        ch = static_cast<char>(std::toupper(static_cast<unsigned char>(ch)));
    }
    return s;
}

std::wstring utf8_to_wide(const std::string& utf8) {
    if (utf8.empty()) {
        return {};
    }
    const int len = MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), nullptr, 0);
    if (len <= 0) {
        return {};
    }
    std::wstring wide(static_cast<size_t>(len), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), wide.data(), len);
    return wide;
}

double roundup_1_decimal(double value) {
    const double clamped = std::max(0.0, std::min(10.0, value));
    const long long int_input = static_cast<long long>(std::llround(clamped * 100000.0));
    if (int_input % 10000 == 0) {
        return static_cast<double>(int_input) / 100000.0;
    }
    return static_cast<double>((int_input / 10000) + 1) / 10.0;
}

std::string severity_from_score(double score) {
    if (score >= 9.0) return "CRITICAL";
    if (score >= 7.0) return "HIGH";
    if (score >= 4.0) return "MEDIUM";
    return "LOW";
}

std::string normalize_severity_label(const std::string& raw) {
    const std::string up = to_upper_copy(trim_copy(raw));
    if (up == "CRITICAL") return "CRITICAL";
    if (up == "HIGH") return "HIGH";
    if (up == "MEDIUM" || up == "MODERATE") return "MEDIUM";
    if (up == "LOW") return "LOW";
    return "";
}

double fallback_score_from_severity(const std::string& normalized_sev) {
    if (normalized_sev == "CRITICAL") return 9.5;
    if (normalized_sev == "HIGH") return 7.5;
    if (normalized_sev == "MEDIUM") return 5.5;
    if (normalized_sev == "LOW") return 2.5;
    return 5.5;
}

// Official FIRST.org CVSS v3.0 / v3.1 Base Score formula.
bool parse_cvss_v3_base_score(const std::string& raw_vector, double* out_score) {
    const std::string vec = to_upper_copy(trim_copy(raw_vector));
    if (vec.rfind("CVSS:3.0/", 0) != 0 && vec.rfind("CVSS:3.1/", 0) != 0) {
        return false;
    }

    std::map<std::string, std::string> m;
    std::istringstream iss(vec);
    std::string token;
    while (std::getline(iss, token, '/')) {
        const size_t colon = token.find(':');
        if (colon != std::string::npos) {
            m[token.substr(0, colon)] = token.substr(colon + 1);
        }
    }

    const auto av_it = m.find("AV");
    const auto ac_it = m.find("AC");
    const auto pr_it = m.find("PR");
    const auto ui_it = m.find("UI");
    const auto s_it = m.find("S");
    const auto c_it = m.find("C");
    const auto i_it = m.find("I");
    const auto a_it = m.find("A");
    if (av_it == m.end() || ac_it == m.end() || pr_it == m.end() || ui_it == m.end() ||
        s_it == m.end() || c_it == m.end() || i_it == m.end() || a_it == m.end()) {
        return false;
    }

    double av = 0.0;
    if (av_it->second == "N") av = 0.85;
    else if (av_it->second == "A") av = 0.62;
    else if (av_it->second == "L") av = 0.55;
    else if (av_it->second == "P") av = 0.20;
    else return false;

    double ac = 0.0;
    if (ac_it->second == "L") ac = 0.77;
    else if (ac_it->second == "H") ac = 0.44;
    else return false;

    bool scope_changed = false;
    if (s_it->second == "U") scope_changed = false;
    else if (s_it->second == "C") scope_changed = true;
    else return false;

    double pr = 0.0;
    if (pr_it->second == "N") pr = 0.85;
    else if (pr_it->second == "L") pr = scope_changed ? 0.68 : 0.62;
    else if (pr_it->second == "H") pr = scope_changed ? 0.50 : 0.27;
    else return false;

    double ui = 0.0;
    if (ui_it->second == "N") ui = 0.85;
    else if (ui_it->second == "R") ui = 0.62;
    else return false;

    auto impact_weight = [](const std::string& val, double* w) -> bool {
        if (val == "N") { *w = 0.0; return true; }
        if (val == "L") { *w = 0.22; return true; }
        if (val == "H") { *w = 0.56; return true; }
        return false;
    };

    double cw = 0.0, iw = 0.0, aw = 0.0;
    if (!impact_weight(c_it->second, &cw) ||
        !impact_weight(i_it->second, &iw) ||
        !impact_weight(a_it->second, &aw)) {
        return false;
    }

    const double iss_val = 1.0 - ((1.0 - cw) * (1.0 - iw) * (1.0 - aw));
    double impact = 0.0;
    if (!scope_changed) {
        impact = 6.42 * iss_val;
    } else {
        impact = 7.52 * (iss_val - 0.029) - 3.25 * std::pow(iss_val - 0.02, 15.0);
    }

    if (impact <= 0.0) {
        *out_score = 0.0;
        return true;
    }

    const double exploitability = 8.22 * av * ac * pr * ui;
    const double raw_base = scope_changed
        ? std::min(1.08 * (impact + exploitability), 10.0)
        : std::min(impact + exploitability, 10.0);

    *out_score = roundup_1_decimal(raw_base);
    return true;
}

bool try_parse_numeric_score(const std::string& s, double* out_score) {
    const std::string t = trim_copy(s);
    if (t.empty()) return false;
    char* end_ptr = nullptr;
    const double v = std::strtod(t.c_str(), &end_ptr);
    if (end_ptr == t.c_str() || *end_ptr != '\0' || !std::isfinite(v)) {
        return false;
    }
    const double clamped = std::max(0.0, std::min(10.0, v));
    *out_score = std::round(clamped * 10.0) / 10.0;
    return true;
}

std::string extract_fixed_version_from_affected(const json& affected_entry) {
    if (!affected_entry.is_object() || !affected_entry.contains("ranges") ||
        !affected_entry["ranges"].is_array()) {
        return "";
    }
    for (const auto& range : affected_entry["ranges"]) {
        if (!range.is_object() || !range.contains("events") || !range["events"].is_array()) {
            continue;
        }
        for (const auto& ev : range["events"]) {
            if (ev.is_object() && ev.contains("fixed") && ev["fixed"].is_string()) {
                const std::string fx = trim_copy(ev["fixed"].get<std::string>());
                if (!fx.empty()) {
                    return fx;
                }
            }
        }
    }
    return "";
}

bool package_name_matches(const std::string& osv_name, const std::string& pkg_name) {
    if (pkg_name.empty()) return false;
    if (osv_name == pkg_name) return true;
    // Handle Maven groupId:artifactId matching bare artifactId
    const std::string suffix = ":" + pkg_name;
    if (osv_name.size() > suffix.size() &&
        osv_name.compare(osv_name.size() - suffix.size(), suffix.size(), suffix) == 0) {
        return true;
    }
    return false;
}

std::string format_winhttp_error(const std::string& prefix, DWORD code) {
    std::ostringstream oss;
    oss << prefix << " (WinHTTP error " << code << ")";
    return oss.str();
}

bool winhttp_request(HINTERNET h_connect,
                     const wchar_t* method,
                     const std::wstring& path,
                     const std::string& body,
                     std::string* out_response,
                     std::string* err_msg) {
    WinHttpHandle h_request(WinHttpOpenRequest(
        h_connect,
        method,
        path.c_str(),
        nullptr,
        WINHTTP_NO_REFERER,
        WINHTTP_DEFAULT_ACCEPT_TYPES,
        WINHTTP_FLAG_SECURE));
    if (!h_request) {
        if (err_msg) *err_msg = format_winhttp_error("WinHttpOpenRequest failed", GetLastError());
        return false;
    }

    // 8s resolve/connect, 15s send/receive timeouts
    WinHttpSetTimeouts(h_request, 8000, 8000, 15000, 15000);

    const wchar_t* headers = body.empty() ? WINHTTP_NO_ADDITIONAL_HEADERS
                                          : L"Content-Type: application/json\r\n";
    const DWORD headers_len = body.empty() ? 0 : static_cast<DWORD>(-1L);
    LPVOID body_ptr = body.empty() ? WINHTTP_NO_REQUEST_DATA
                                   : const_cast<char*>(body.data());
    const DWORD body_len = static_cast<DWORD>(body.size());

    if (!WinHttpSendRequest(h_request, headers, headers_len, body_ptr, body_len, body_len, 0)) {
        if (err_msg) *err_msg = format_winhttp_error("WinHttpSendRequest failed", GetLastError());
        return false;
    }

    if (!WinHttpReceiveResponse(h_request, nullptr)) {
        if (err_msg) *err_msg = format_winhttp_error("WinHttpReceiveResponse failed", GetLastError());
        return false;
    }

    DWORD status_code = 0;
    DWORD status_size = sizeof(status_code);
    if (!WinHttpQueryHeaders(
            h_request,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            WINHTTP_HEADER_NAME_BY_INDEX,
            &status_code,
            &status_size,
            WINHTTP_NO_HEADER_INDEX)) {
        if (err_msg) *err_msg = format_winhttp_error("WinHttpQueryHeaders failed", GetLastError());
        return false;
    }

    std::string response_buf;
    for (;;) {
        DWORD available = 0;
        if (!WinHttpQueryDataAvailable(h_request, &available)) {
            if (err_msg) *err_msg = format_winhttp_error("WinHttpQueryDataAvailable failed", GetLastError());
            return false;
        }
        if (available == 0) {
            break;
        }
        const size_t old_size = response_buf.size();
        response_buf.resize(old_size + available);
        DWORD bytes_read = 0;
        if (!WinHttpReadData(h_request, response_buf.data() + old_size, available, &bytes_read)) {
            if (err_msg) *err_msg = format_winhttp_error("WinHttpReadData failed", GetLastError());
            return false;
        }
        response_buf.resize(old_size + bytes_read);
    }

    if (status_code < 200 || status_code >= 300) {
        if (err_msg) {
            std::ostringstream oss;
            oss << "OSV HTTP status " << status_code;
            *err_msg = oss.str();
        }
        return false;
    }

    if (out_response) {
        *out_response = std::move(response_buf);
    }
    return true;
}

} // namespace

std::string normalize_osv_ecosystem(const std::string& eco) {
    const std::string trimmed = trim_copy(eco);
    const std::string lower = to_lower_copy(trimmed);
    if (lower == "npm") return "npm";
    if (lower == "maven") return "Maven";
    if (lower == "crates.io" || lower == "cargo" || lower == "rust") return "crates.io";
    if (lower == "pypi" || lower == "python") return "PyPI";
    if (lower == "go" || lower == "golang") return "Go";
    if (lower == "nuget") return "NuGet";
    if (lower == "packagist") return "Packagist";
    if (lower == "rubygems") return "RubyGems";
    if (lower == "debian" || lower == "apt") return "Debian";
    if (lower == "alpine") return "Alpine";
    return trimmed;
}

std::string build_osv_querybatch_json(const std::vector<OsvQueryItem>& batch) {
    json queries = json::array();
    for (const auto& item : batch) {
        queries.push_back({
            {"package", {
                {"name", item.name},
                {"ecosystem", normalize_osv_ecosystem(item.ecosystem)}
            }},
            {"version", item.version}
        });
    }
    json root = {{"queries", std::move(queries)}};
    return root.dump();
}

OsvMatchedVuln parse_osv_vuln_detail_json(const std::string& detail_json,
                                          int component_db_id,
                                          const std::string& pkg_name) {
    OsvMatchedVuln out{};
    out.component_db_id = component_db_id;
    out.cvss_score = 5.5;
    out.severity = "MEDIUM";

    const json doc = json::parse(detail_json, nullptr, false);
    if (doc.is_discarded() || !doc.is_object()) {
        return out;
    }

    // 1. Prefer CVE-* alias, otherwise fall back to primary advisory id
    std::string primary_id;
    if (doc.contains("id") && doc["id"].is_string()) {
        primary_id = trim_copy(doc["id"].get<std::string>());
    }
    std::string chosen_id = primary_id;
    if (doc.contains("aliases") && doc["aliases"].is_array()) {
        for (const auto& alias : doc["aliases"]) {
            if (alias.is_string()) {
                const std::string a = trim_copy(alias.get<std::string>());
                if (a.rfind("CVE-", 0) == 0) {
                    chosen_id = a;
                    break;
                }
            }
        }
    }
    out.cve_id = chosen_id;

    // 2. Parse CVSS score from severity[] (prefer CVSS_V3 vector or numeric score)
    bool has_score = false;
    double score_val = 0.0;
    if (doc.contains("severity") && doc["severity"].is_array()) {
        for (const auto& sev : doc["severity"]) {
            if (!sev.is_object() || !sev.contains("score")) {
                continue;
            }
            const auto& sc = sev["score"];
            double candidate = 0.0;
            bool ok = false;
            if (sc.is_string()) {
                const std::string s = sc.get<std::string>();
                ok = parse_cvss_v3_base_score(s, &candidate) || try_parse_numeric_score(s, &candidate);
            } else if (sc.is_number()) {
                candidate = std::max(0.0, std::min(10.0, sc.get<double>()));
                candidate = std::round(candidate * 10.0) / 10.0;
                ok = true;
            }
            if (ok) {
                score_val = candidate;
                has_score = true;
                const std::string type = (sev.contains("type") && sev["type"].is_string())
                    ? sev["type"].get<std::string>()
                    : "";
                if (type == "CVSS_V3") {
                    break;
                }
            }
        }
    }

    // 3. Fallback textual severity from database_specific.severity
    std::string db_sev;
    if (doc.contains("database_specific") && doc["database_specific"].is_object()) {
        const auto& dbs = doc["database_specific"];
        if (dbs.contains("severity") && dbs["severity"].is_string()) {
            db_sev = normalize_severity_label(dbs["severity"].get<std::string>());
        }
    }

    if (has_score) {
        out.cvss_score = std::round(std::max(0.0, std::min(10.0, score_val)) * 10.0) / 10.0;
        out.severity = severity_from_score(out.cvss_score);
    } else if (!db_sev.empty()) {
        out.severity = db_sev;
        out.cvss_score = fallback_score_from_severity(out.severity);
    } else {
        out.severity = "MEDIUM";
        out.cvss_score = 5.5;
    }

    // 4. Extract fixed_version from affected[].ranges[].events[] (prefer matching pkg_name)
    if (doc.contains("affected") && doc["affected"].is_array()) {
        std::string fallback_fix;
        for (const auto& aff : doc["affected"]) {
            if (!aff.is_object()) continue;
            const std::string fx = extract_fixed_version_from_affected(aff);
            if (fx.empty()) continue;

            std::string aff_pkg_name;
            if (aff.contains("package") && aff["package"].is_object() &&
                aff["package"].contains("name") && aff["package"]["name"].is_string()) {
                aff_pkg_name = aff["package"]["name"].get<std::string>();
            }
            if (package_name_matches(aff_pkg_name, pkg_name)) {
                out.fixed_version = fx;
                break;
            }
            if (fallback_fix.empty()) {
                fallback_fix = fx;
            }
        }
        if (out.fixed_version.empty()) {
            out.fixed_version = fallback_fix;
        }
    }

    // 5. Extract description (summary preferred, then details)
    std::string desc;
    if (doc.contains("summary") && doc["summary"].is_string()) {
        desc = trim_copy(doc["summary"].get<std::string>());
    }
    if (desc.empty() && doc.contains("details") && doc["details"].is_string()) {
        desc = trim_copy(doc["details"].get<std::string>());
    }
    if (desc.size() > 512) {
        size_t len = 512;
        while (len > 0 && (static_cast<unsigned char>(desc[len]) & 0xC0) == 0x80) {
            --len;
        }
        desc.resize(len);
    }
    out.description = std::move(desc);

    return out;
}

bool sync_vulnerabilities_from_osv(const std::vector<OsvQueryItem>& items,
                                   std::vector<OsvMatchedVuln>* out_vulns,
                                   std::string* err_msg) {
    if (!out_vulns) {
        if (err_msg) *err_msg = "out_vulns pointer is null";
        return false;
    }
    out_vulns->clear();
    if (items.empty()) {
        return true;
    }

    WinHttpHandle h_session(WinHttpOpen(
        L"VulnRipple-OSV-Client/1.0",
        WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
        WINHTTP_NO_PROXY_NAME,
        WINHTTP_NO_PROXY_BYPASS,
        0));
    if (!h_session) {
        if (err_msg) *err_msg = format_winhttp_error("WinHttpOpen failed", GetLastError());
        return false;
    }

    WinHttpHandle h_connect(WinHttpConnect(
        h_session,
        L"api.osv.dev",
        INTERNET_DEFAULT_HTTPS_PORT,
        0));
    if (!h_connect) {
        if (err_msg) *err_msg = format_winhttp_error("WinHttpConnect failed", GetLastError());
        return false;
    }

    std::map<std::string, std::string> detail_cache;
    std::set<std::pair<int, std::string>> seen_pairs;

    constexpr size_t kBatchSize = 500;
    for (size_t offset = 0; offset < items.size(); offset += kBatchSize) {
        const size_t end = std::min(offset + kBatchSize, items.size());
        std::vector<OsvQueryItem> batch(items.begin() + static_cast<ptrdiff_t>(offset),
                                        items.begin() + static_cast<ptrdiff_t>(end));

        const std::string req_body = build_osv_querybatch_json(batch);
        std::string resp_body;
        if (!winhttp_request(h_connect, L"POST", L"/v1/querybatch", req_body, &resp_body, err_msg)) {
            return false;
        }

        const json resp_json = json::parse(resp_body, nullptr, false);
        if (resp_json.is_discarded() || !resp_json.is_object() ||
            !resp_json.contains("results") || !resp_json["results"].is_array()) {
            if (err_msg) *err_msg = "Invalid JSON response from OSV querybatch";
            return false;
        }

        const auto& results = resp_json["results"];
        const size_t count = std::min(results.size(), batch.size());
        for (size_t i = 0; i < count; ++i) {
            const auto& entry = results[i];
            if (!entry.is_object() || !entry.contains("vulns") || !entry["vulns"].is_array()) {
                continue;
            }
            const auto& item = batch[i];
            for (const auto& v : entry["vulns"]) {
                if (!v.is_object() || !v.contains("id") || !v["id"].is_string()) {
                    continue;
                }
                const std::string osv_id = trim_copy(v["id"].get<std::string>());
                if (osv_id.empty()) {
                    continue;
                }

                auto cache_it = detail_cache.find(osv_id);
                if (cache_it == detail_cache.end()) {
                    const std::wstring detail_path = L"/v1/vulns/" + utf8_to_wide(osv_id);
                    std::string detail_body;
                    std::string detail_err;
                    if (!winhttp_request(h_connect, L"GET", detail_path, "", &detail_body, &detail_err)) {
                        if (err_msg) {
                            *err_msg = "Failed to fetch OSV vuln detail for " + osv_id + ": " + detail_err;
                        }
                        return false;
                    }
                    cache_it = detail_cache.emplace(osv_id, std::move(detail_body)).first;
                }

                OsvMatchedVuln matched = parse_osv_vuln_detail_json(
                    cache_it->second,
                    item.component_db_id,
                    item.name);
                if (matched.cve_id.empty()) {
                    matched.cve_id = osv_id;
                }

                const auto dedup_key = std::make_pair(matched.component_db_id, matched.cve_id);
                if (seen_pairs.insert(dedup_key).second) {
                    out_vulns->push_back(std::move(matched));
                }
            }
        }
    }

    return true;
}
