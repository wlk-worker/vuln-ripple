#include "db_manager.h"
#include "auth_util.h"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdlib>
#include <fstream>
#include <iomanip>
#include <sstream>
#include <unordered_map>

#include <mysql.h>

namespace {

std::string safe_str(const char* s) {
    return s ? std::string(s) : std::string();
}

int safe_int(const char* s) {
    return s ? std::atoi(s) : 0;
}

double safe_double(const char* s) {
    return s ? std::atof(s) : 0.0;
}

void set_err(std::string* err, const std::string& msg) {
    if (err) {
        *err = msg;
    }
}

std::string esc_sql(MYSQL* conn, const std::string& input) {
    if (!conn || input.empty()) {
        return "";
    }
    std::string out(input.size() * 2 + 1, '\0');
    const unsigned long n = mysql_real_escape_string(
        conn, &out[0], input.data(), static_cast<unsigned long>(input.size()));
    out.resize(n);
    return out;
}

std::string esc_like(MYSQL* conn, const std::string& input) {
    std::string escaped;
    escaped.reserve(input.size() * 2);
    for (char c : input) {
        if (c == '\\' || c == '%' || c == '_') {
            escaped.push_back('\\');
        }
        escaped.push_back(c);
    }
    return esc_sql(conn, escaped);
}

std::string quote_ident(const std::string& ident) {
    std::string out;
    out.reserve(ident.size() + 4);
    out.push_back('`');
    for (char c : ident) {
        if (c == '`') {
            out.push_back('`');
        }
        out.push_back(c);
    }
    out.push_back('`');
    return out;
}

std::string normalize_source_type(const std::string& st) {
    if (st == "CSV" || st == "NPM_LOCK" || st == "CARGO_LOCK" || st == "CYCLONEDX" || st == "MANUAL") {
        return st;
    }
    return "CSV";
}

std::string normalize_severity(const std::string& sev, double cvss) {
    std::string up = sev;
    for (char& c : up) {
        c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    }
    if (up == "LOW" || up == "MEDIUM" || up == "HIGH" || up == "CRITICAL") {
        return up;
    }
    if (cvss >= 9.0) return "CRITICAL";
    if (cvss >= 7.0) return "HIGH";
    if (cvss >= 4.0) return "MEDIUM";
    return "LOW";
}

std::string format_decimal(double val, int precision) {
    std::ostringstream oss;
    oss << std::fixed << std::setprecision(precision) << val;
    return oss.str();
}

std::string read_file_utf8(const std::string& path, bool* ok) {
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs.is_open()) {
        if (ok) *ok = false;
        return "";
    }
    std::ostringstream oss;
    oss << ifs.rdbuf();
    std::string data = oss.str();
    // Strip UTF-8 BOM if present
    if (data.size() >= 3 &&
        static_cast<unsigned char>(data[0]) == 0xEF &&
        static_cast<unsigned char>(data[1]) == 0xBB &&
        static_cast<unsigned char>(data[2]) == 0xBF) {
        data.erase(0, 3);
    }
    if (ok) *ok = true;
    return data;
}

std::string trim_leading_ws_and_comments(const std::string& s) {
    size_t i = 0;
    const size_t n = s.size();
    while (i < n) {
        while (i < n && std::isspace(static_cast<unsigned char>(s[i]))) {
            ++i;
        }
        if (i + 1 < n && s[i] == '-' && s[i + 1] == '-') {
            while (i < n && s[i] != '\n') ++i;
            continue;
        }
        if (i < n && s[i] == '#') {
            while (i < n && s[i] != '\n') ++i;
            continue;
        }
        if (i + 1 < n && s[i] == '/' && s[i + 1] == '*') {
            i += 2;
            while (i + 1 < n && !(s[i] == '*' && s[i + 1] == '/')) ++i;
            if (i + 1 < n) i += 2;
            continue;
        }
        break;
    }
    return s.substr(i);
}

std::string to_upper_ascii(const std::string& s) {
    std::string out = s;
    for (char& c : out) {
        c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    }
    return out;
}

bool starts_with_ci(const std::string& s, const std::string& prefix) {
    if (s.size() < prefix.size()) return false;
    return to_upper_ascii(s.substr(0, prefix.size())) == to_upper_ascii(prefix);
}

std::vector<std::string> split_sql_statements(const std::string& sql) {
    std::vector<std::string> stmts;
    std::string current;
    current.reserve(256);

    bool in_single = false;
    bool in_double = false;
    bool in_line_comment = false;
    bool in_block_comment = false;

    const size_t n = sql.size();
    for (size_t i = 0; i < n; ++i) {
        const char c = sql[i];
        const char next = (i + 1 < n) ? sql[i + 1] : '\0';

        if (in_line_comment) {
            if (c == '\n') {
                in_line_comment = false;
                current.push_back(c);
            }
            continue;
        }
        if (in_block_comment) {
            if (c == '*' && next == '/') {
                in_block_comment = false;
                ++i;
            }
            continue;
        }

        if (!in_single && !in_double) {
            if ((c == '-' && next == '-' && (i + 2 >= n || std::isspace(static_cast<unsigned char>(sql[i + 2])))) ||
                c == '#') {
                in_line_comment = true;
                continue;
            }
            if (c == '/' && next == '*') {
                in_block_comment = true;
                ++i;
                continue;
            }
            if (c == ';') {
                std::string cleaned = trim_leading_ws_and_comments(current);
                while (!cleaned.empty() && std::isspace(static_cast<unsigned char>(cleaned.back()))) {
                    cleaned.pop_back();
                }
                if (!cleaned.empty()) {
                    stmts.push_back(std::move(cleaned));
                }
                current.clear();
                continue;
            }
        }

        if (c == '\\' && (in_single || in_double) && i + 1 < n) {
            current.push_back(c);
            current.push_back(next);
            ++i;
            continue;
        }
        if (c == '\'' && !in_double) {
            in_single = !in_single;
        } else if (c == '"' && !in_single) {
            in_double = !in_double;
        }
        current.push_back(c);
    }

    std::string cleaned = trim_leading_ws_and_comments(current);
    while (!cleaned.empty() && std::isspace(static_cast<unsigned char>(cleaned.back()))) {
        cleaned.pop_back();
    }
    if (!cleaned.empty()) {
        stmts.push_back(std::move(cleaned));
    }
    return stmts;
}

bool exec_query(MYSQL* conn, const std::string& sql, std::string* err) {
    if (mysql_query(conn, sql.c_str()) != 0) {
        set_err(err, safe_str(mysql_error(conn)));
        return false;
    }
    return true;
}

MYSQL_RES* query_store(MYSQL* conn, const std::string& sql, std::string* err) {
    if (mysql_query(conn, sql.c_str()) != 0) {
        set_err(err, safe_str(mysql_error(conn)));
        return nullptr;
    }
    MYSQL_RES* res = mysql_store_result(conn);
    if (!res && mysql_errno(conn) != 0) {
        set_err(err, safe_str(mysql_error(conn)));
    }
    return res;
}

} // namespace

DbManager::DbManager(const DbConfig& cfg) : cfg_(cfg), conn_(nullptr) {}

DbManager::~DbManager() {
    std::lock_guard<std::mutex> lock(mu_);
    if (conn_) {
        mysql_close(static_cast<MYSQL*>(conn_));
        conn_ = nullptr;
    }
}

bool DbManager::ensure_connected_locked(bool select_db, std::string* err) {
    if (conn_) {
        MYSQL* mysql = static_cast<MYSQL*>(conn_);
        const unsigned long tid_before = mysql_thread_id(mysql);
        if (mysql_ping(mysql) == 0) {
            const unsigned long tid_after = mysql_thread_id(mysql);
            if (tid_before != tid_after) {
                mysql_set_character_set(mysql, "utf8mb4");
                mysql_query(mysql, "SET NAMES utf8mb4");
                if (select_db && !cfg_.database.empty()) {
                    if (mysql_select_db(mysql, cfg_.database.c_str()) != 0) {
                        set_err(err, std::string("mysql_select_db failed: ") + safe_str(mysql_error(mysql)));
                        return false;
                    }
                }
            }
            return true;
        }
        mysql_close(mysql);
        conn_ = nullptr;
    }

    MYSQL* mysql = mysql_init(nullptr);
    if (!mysql) {
        set_err(err, "mysql_init failed");
        return false;
    }
    mysql_options(mysql, MYSQL_SET_CHARSET_NAME, "utf8mb4");
    unsigned int timeout = 10;
    mysql_options(mysql, MYSQL_OPT_CONNECT_TIMEOUT, &timeout);

    const char* db_arg = (select_db && !cfg_.database.empty()) ? cfg_.database.c_str() : nullptr;
    if (!mysql_real_connect(mysql,
                            cfg_.host.c_str(),
                            cfg_.user.c_str(),
                            cfg_.password.c_str(),
                            db_arg,
                            static_cast<unsigned int>(cfg_.port),
                            nullptr,
                            0)) {
        std::string msg = "MySQL connect failed (" + cfg_.host + ":" + std::to_string(cfg_.port) +
                          "): " + safe_str(mysql_error(mysql));
        mysql_close(mysql);
        set_err(err, msg);
        return false;
    }

    mysql_set_character_set(mysql, "utf8mb4");
    mysql_query(mysql, "SET NAMES utf8mb4");
    conn_ = mysql;
    return true;
}

int DbManager::get_project_id_locked(const std::string& project_key) {
    if (!conn_ || project_key.empty()) return 0;
    MYSQL* mysql = static_cast<MYSQL*>(conn_);
    const std::string sql = "SELECT id FROM projects WHERE project_key = '" + esc_sql(mysql, project_key) + "' LIMIT 1";
    MYSQL_RES* res = query_store(mysql, sql, nullptr);
    if (!res) return 0;
    int pid = 0;
    MYSQL_ROW row = mysql_fetch_row(res);
    if (row && row[0]) {
        pid = safe_int(row[0]);
    }
    mysql_free_result(res);
    return pid;
}

bool DbManager::seed_csv_project_locked(const std::string& dir_path, const std::string& project_key,
                                        const std::string& name, const std::string& desc, std::string* err) {
    bool ok_nodes = false, ok_edges = false, ok_vulns = false;
    const std::string nodes_csv = read_file_utf8(dir_path + "/nodes.csv", &ok_nodes);
    const std::string edges_csv = read_file_utf8(dir_path + "/edges.csv", &ok_edges);
    const std::string vulns_csv = read_file_utf8(dir_path + "/vulns.csv", &ok_vulns);
    if (!ok_nodes || !ok_edges) {
        return true; // Optional seed directory not present
    }
    ParsedSBOM sbom;
    if (!parse_csv_bundle(nodes_csv, edges_csv, ok_vulns ? vulns_csv : "", &sbom, err)) {
        return false;
    }
    return import_project_sbom_locked(project_key, name, desc, sbom, true, nullptr, err);
}

bool DbManager::init_schema_and_seed(const std::string& schema_sql_path, const std::string& data_dir, std::string* err) {
    std::lock_guard<std::mutex> lock(mu_);
    // Connect without selecting a database first so we can create cfg_.database cleanly
    if (!ensure_connected_locked(false, err)) {
        return false;
    }
    MYSQL* mysql = static_cast<MYSQL*>(conn_);

    if (cfg_.database.empty()) {
        set_err(err, "Database name is empty");
        return false;
    }

    const std::string create_db_sql =
        "CREATE DATABASE IF NOT EXISTS " + quote_ident(cfg_.database) +
        " CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci";
    if (!exec_query(mysql, create_db_sql, err)) {
        return false;
    }
    if (mysql_select_db(mysql, cfg_.database.c_str()) != 0) {
        set_err(err, std::string("mysql_select_db failed: ") + safe_str(mysql_error(mysql)));
        return false;
    }
    mysql_set_character_set(mysql, "utf8mb4");
    if (!exec_query(mysql, "SET NAMES utf8mb4", err)) {
        return false;
    }

    bool ok_file = false;
    const std::string schema_sql = read_file_utf8(schema_sql_path, &ok_file);
    if (!ok_file) {
        set_err(err, "Failed to read schema SQL file: " + schema_sql_path);
        return false;
    }

    const auto statements = split_sql_statements(schema_sql);
    for (const auto& stmt : statements) {
        // Enforce strict database isolation by skipping CREATE DATABASE / USE inside schema.sql
        if (starts_with_ci(stmt, "CREATE DATABASE") || starts_with_ci(stmt, "USE ")) {
            continue;
        }
        if (!exec_query(mysql, stmt, err)) {
            return false;
        }
    }

    // Ensure default RBAC users exist even if schema.sql omits seed inserts
    const std::string admin_hash = hash_password_salted("admin123", "vrsalt");
    const std::string analyst_hash = hash_password_salted("123456", "vrsalt");
    const std::string seed_users_sql =
        "INSERT IGNORE INTO users (username, password_hash, role) VALUES "
        "('admin', '" + esc_sql(mysql, admin_hash) + "', 'ADMIN'), "
        "('analyst', '" + esc_sql(mysql, analyst_hash) + "', 'ANALYST')";
    if (!exec_query(mysql, seed_users_sql, err)) {
        return false;
    }

    // Auto-seed demo & real datasets only when projects table is empty
    MYSQL_RES* res = query_store(mysql, "SELECT COUNT(*) FROM projects", err);
    if (!res) {
        return false;
    }
    int proj_count = 0;
    MYSQL_ROW row = mysql_fetch_row(res);
    if (row && row[0]) {
        proj_count = safe_int(row[0]);
    }
    mysql_free_result(res);

    if (proj_count == 0 && !data_dir.empty()) {
        if (!seed_csv_project_locked(
                data_dir + "/demo_set",
                "demo",
                u8"精简企业微服务演示集",
                u8"42个组件、68条依赖与5个真实高危漏洞的精简微服务演示拓扑",
                err)) {
            return false;
        }
        if (!seed_csv_project_locked(
                data_dir + "/real_set",
                "real",
                u8"真实开源生态切片集",
                u8"真实开源生态多语言依赖拓扑数据集（npm / PyPI / Maven）",
                err)) {
            return false;
        }
    }

    return true;
}

bool DbManager::authenticate_user(const std::string& username, const std::string& password,
                                  int* out_uid, std::string* out_role) {
    std::lock_guard<std::mutex> lock(mu_);
    if (!ensure_connected_locked(true, nullptr)) {
        return false;
    }
    MYSQL* mysql = static_cast<MYSQL*>(conn_);
    const std::string sql =
        "SELECT id, password_hash, role FROM users WHERE username = '" + esc_sql(mysql, username) + "' LIMIT 1";
    MYSQL_RES* res = query_store(mysql, sql, nullptr);
    if (!res) {
        return false;
    }
    bool ok = false;
    MYSQL_ROW row = mysql_fetch_row(res);
    if (row && row[0] && row[1] && row[2]) {
        const std::string stored_hash = safe_str(row[1]);
        if (verify_password_salted(password, stored_hash)) {
            if (out_uid) *out_uid = safe_int(row[0]);
            if (out_role) *out_role = safe_str(row[2]);
            ok = true;
        }
    }
    mysql_free_result(res);
    return ok;
}

std::vector<ProjectRecord> DbManager::list_projects() {
    std::lock_guard<std::mutex> lock(mu_);
    std::vector<ProjectRecord> out;
    if (!ensure_connected_locked(true, nullptr)) {
        return out;
    }
    MYSQL* mysql = static_cast<MYSQL*>(conn_);
    const std::string sql =
        "SELECT p.id, p.project_key, p.name, p.source_type, p.description, p.created_at, "
        "       (SELECT COUNT(*) FROM components c WHERE c.project_id = p.id) AS comp_cnt, "
        "       (SELECT COUNT(*) FROM dependencies d WHERE d.project_id = p.id) AS edge_cnt, "
        "       (SELECT COUNT(*) FROM vulnerabilities v WHERE v.project_id = p.id) AS vuln_cnt "
        "FROM projects p ORDER BY p.id ASC";
    MYSQL_RES* res = query_store(mysql, sql, nullptr);
    if (!res) {
        return out;
    }
    MYSQL_ROW row;
    while ((row = mysql_fetch_row(res)) != nullptr) {
        ProjectRecord r;
        r.id = safe_int(row[0]);
        r.project_key = safe_str(row[1]);
        r.name = safe_str(row[2]);
        r.source_type = safe_str(row[3]);
        r.description = safe_str(row[4]);
        r.created_at = safe_str(row[5]);
        r.comp_count = safe_int(row[6]);
        r.edge_count = safe_int(row[7]);
        r.vuln_count = safe_int(row[8]);
        out.push_back(std::move(r));
    }
    mysql_free_result(res);
    return out;
}

bool DbManager::get_project_by_key(const std::string& key, ProjectRecord* out) {
    std::lock_guard<std::mutex> lock(mu_);
    if (!ensure_connected_locked(true, nullptr) || key.empty()) {
        return false;
    }
    MYSQL* mysql = static_cast<MYSQL*>(conn_);
    const std::string sql =
        "SELECT p.id, p.project_key, p.name, p.source_type, p.description, p.created_at, "
        "       (SELECT COUNT(*) FROM components c WHERE c.project_id = p.id) AS comp_cnt, "
        "       (SELECT COUNT(*) FROM dependencies d WHERE d.project_id = p.id) AS edge_cnt, "
        "       (SELECT COUNT(*) FROM vulnerabilities v WHERE v.project_id = p.id) AS vuln_cnt "
        "FROM projects p WHERE p.project_key = '" + esc_sql(mysql, key) + "' LIMIT 1";
    MYSQL_RES* res = query_store(mysql, sql, nullptr);
    if (!res) {
        return false;
    }
    MYSQL_ROW row = mysql_fetch_row(res);
    bool found = false;
    if (row) {
        if (out) {
            out->id = safe_int(row[0]);
            out->project_key = safe_str(row[1]);
            out->name = safe_str(row[2]);
            out->source_type = safe_str(row[3]);
            out->description = safe_str(row[4]);
            out->created_at = safe_str(row[5]);
            out->comp_count = safe_int(row[6]);
            out->edge_count = safe_int(row[7]);
            out->vuln_count = safe_int(row[8]);
        }
        found = true;
    }
    mysql_free_result(res);
    return found;
}

bool DbManager::import_project_sbom_locked(const std::string& project_key, const std::string& name,
                                           const std::string& desc, const ParsedSBOM& sbom, bool overwrite,
                                           int* out_proj_id, std::string* err) {
    if (project_key.empty()) {
        set_err(err, "project_key cannot be empty");
        return false;
    }
    if (!ensure_connected_locked(true, err)) {
        return false;
    }
    MYSQL* mysql = static_cast<MYSQL*>(conn_);
    const std::string src_type = normalize_source_type(sbom.detected_source_type);
    const std::string proj_name = name.empty() ? project_key : name;

    if (!exec_query(mysql, "START TRANSACTION", err)) {
        return false;
    }

    auto rollback_and_fail = [&](const std::string& msg) -> bool {
        mysql_query(mysql, "ROLLBACK");
        set_err(err, msg);
        return false;
    };

    int project_id = get_project_id_locked(project_key);
    if (project_id > 0) {
        if (!overwrite) {
            return rollback_and_fail("Project already exists: " + project_key);
        }
        const std::string pid_s = std::to_string(project_id);
        std::string qerr;
        if (!exec_query(mysql, "DELETE FROM vulnerabilities WHERE project_id = " + pid_s, &qerr) ||
            !exec_query(mysql, "DELETE FROM dependencies WHERE project_id = " + pid_s, &qerr) ||
            !exec_query(mysql, "DELETE FROM components WHERE project_id = " + pid_s, &qerr)) {
            return rollback_and_fail(qerr);
        }
        const std::string upd_sql =
            "UPDATE projects SET name = '" + esc_sql(mysql, proj_name) +
            "', source_type = '" + src_type +
            "', description = '" + esc_sql(mysql, desc) +
            "' WHERE id = " + pid_s;
        if (!exec_query(mysql, upd_sql, &qerr)) {
            return rollback_and_fail(qerr);
        }
    } else {
        const std::string ins_sql =
            "INSERT INTO projects (project_key, name, source_type, description) VALUES ('" +
            esc_sql(mysql, project_key) + "', '" +
            esc_sql(mysql, proj_name) + "', '" +
            src_type + "', '" +
            esc_sql(mysql, desc) + "')";
        std::string qerr;
        if (!exec_query(mysql, ins_sql, &qerr)) {
            return rollback_and_fail(qerr);
        }
        project_id = static_cast<int>(mysql_insert_id(mysql));
    }

    const std::string pid_s = std::to_string(project_id);

    // 1. Batch insert components (chunks of 200)
    constexpr size_t COMP_BATCH = 200;
    for (size_t i = 0; i < sbom.components.size(); i += COMP_BATCH) {
        const size_t end = std::min(i + COMP_BATCH, sbom.components.size());
        std::ostringstream oss;
        oss << "INSERT IGNORE INTO components (project_id, name, version, ecosystem) VALUES ";
        bool first = true;
        for (size_t j = i; j < end; ++j) {
            const auto& c = sbom.components[j];
            if (!first) oss << ',';
            first = false;
            const std::string eco = c.ecosystem.empty() ? "Maven" : c.ecosystem;
            oss << '(' << pid_s << ",'" << esc_sql(mysql, c.name) << "','"
                << esc_sql(mysql, c.version) << "','" << esc_sql(mysql, eco) << "')";
        }
        if (!first) {
            std::string qerr;
            if (!exec_query(mysql, oss.str(), &qerr)) {
                return rollback_and_fail(qerr);
            }
        }
    }

    // Build mapping from sbom component index -> DB component id
    std::unordered_map<std::string, int> key_to_db_id;
    if (!sbom.components.empty()) {
        std::string qerr;
        MYSQL_RES* res = query_store(
            mysql, "SELECT id, name, version FROM components WHERE project_id = " + pid_s, &qerr);
        if (!res) {
            return rollback_and_fail(qerr);
        }
        MYSQL_ROW row;
        while ((row = mysql_fetch_row(res)) != nullptr) {
            const int db_id = safe_int(row[0]);
            std::string k = safe_str(row[1]);
            k.push_back('\0');
            k += safe_str(row[2]);
            key_to_db_id[std::move(k)] = db_id;
        }
        mysql_free_result(res);
    }

    std::vector<int> idx_to_db_id(sbom.components.size(), 0);
    for (size_t i = 0; i < sbom.components.size(); ++i) {
        std::string k = sbom.components[i].name;
        k.push_back('\0');
        k += sbom.components[i].version;
        const auto it = key_to_db_id.find(k);
        if (it != key_to_db_id.end()) {
            idx_to_db_id[i] = it->second;
        }
    }

    // 2. Batch insert dependencies (chunks of 500)
    constexpr size_t EDGE_BATCH = 500;
    const int n_comp = static_cast<int>(idx_to_db_id.size());
    for (size_t i = 0; i < sbom.dependencies.size(); i += EDGE_BATCH) {
        const size_t end = std::min(i + EDGE_BATCH, sbom.dependencies.size());
        std::ostringstream oss;
        oss << "INSERT IGNORE INTO dependencies (project_id, src_id, dst_id, dep_scope) VALUES ";
        bool first = true;
        for (size_t j = i; j < end; ++j) {
            const auto& d = sbom.dependencies[j];
            if (d.src_idx < 0 || d.src_idx >= n_comp || d.dst_idx < 0 || d.dst_idx >= n_comp) {
                continue;
            }
            const int src_db = idx_to_db_id[d.src_idx];
            const int dst_db = idx_to_db_id[d.dst_idx];
            if (src_db <= 0 || dst_db <= 0 || src_db == dst_db) {
                continue;
            }
            if (!first) oss << ',';
            first = false;
            oss << '(' << pid_s << ',' << src_db << ',' << dst_db << ",'"
                << (d.is_runtime ? "RUNTIME" : "DEV") << "')";
        }
        if (!first) {
            std::string qerr;
            if (!exec_query(mysql, oss.str(), &qerr)) {
                return rollback_and_fail(qerr);
            }
        }
    }

    // 3. Batch insert vulnerabilities (chunks of 200)
    constexpr size_t VULN_BATCH = 200;
    for (size_t i = 0; i < sbom.vulnerabilities.size(); i += VULN_BATCH) {
        const size_t end = std::min(i + VULN_BATCH, sbom.vulnerabilities.size());
        std::ostringstream oss;
        oss << "INSERT INTO vulnerabilities "
            << "(project_id, cve_id, component_id, cvss_score, severity, fixed_version, description) VALUES ";
        bool first = true;
        for (size_t j = i; j < end; ++j) {
            const auto& v = sbom.vulnerabilities[j];
            if (v.comp_idx < 0 || v.comp_idx >= n_comp || v.cve_id.empty()) {
                continue;
            }
            const int comp_db = idx_to_db_id[v.comp_idx];
            if (comp_db <= 0) continue;
            const double cvss = std::max(0.0, std::min(10.0, v.cvss_score));
            const std::string sev = normalize_severity(v.severity, cvss);
            if (!first) oss << ',';
            first = false;
            oss << '(' << pid_s << ",'" << esc_sql(mysql, v.cve_id) << "'," << comp_db << ','
                << format_decimal(cvss, 1) << ",'" << sev << "','"
                << esc_sql(mysql, v.fixed_version) << "','"
                << esc_sql(mysql, v.description) << "')";
        }
        if (!first) {
            oss << " ON DUPLICATE KEY UPDATE "
                << "cvss_score = VALUES(cvss_score), severity = VALUES(severity), "
                << "fixed_version = VALUES(fixed_version), description = VALUES(description)";
            std::string qerr;
            if (!exec_query(mysql, oss.str(), &qerr)) {
                return rollback_and_fail(qerr);
            }
        }
    }

    std::string qerr;
    if (!exec_query(mysql, "COMMIT", &qerr)) {
        return rollback_and_fail(qerr);
    }

    if (out_proj_id) {
        *out_proj_id = project_id;
    }
    return true;
}

bool DbManager::import_project_sbom(const std::string& project_key, const std::string& name,
                                    const std::string& desc, const ParsedSBOM& sbom, bool overwrite,
                                    int* out_proj_id, std::string* err) {
    std::lock_guard<std::mutex> lock(mu_);
    return import_project_sbom_locked(project_key, name, desc, sbom, overwrite, out_proj_id, err);
}

bool DbManager::delete_project(const std::string& project_key, std::string* err) {
    if (project_key == "demo") {
        set_err(err, "Built-in demo project cannot be deleted");
        return false;
    }
    std::lock_guard<std::mutex> lock(mu_);
    if (!ensure_connected_locked(true, err)) {
        return false;
    }
    MYSQL* mysql = static_cast<MYSQL*>(conn_);
    const std::string sql =
        "DELETE FROM projects WHERE project_key = '" + esc_sql(mysql, project_key) + "'";
    if (!exec_query(mysql, sql, err)) {
        return false;
    }
    if (mysql_affected_rows(mysql) == 0) {
        set_err(err, "Project not found: " + project_key);
        return false;
    }
    return true;
}

bool DbManager::load_project_graph(const std::string& project_key, DependencyGraph** out_graph, std::string* err) {
    if (!out_graph) {
        set_err(err, "out_graph is null");
        return false;
    }
    *out_graph = nullptr;

    std::lock_guard<std::mutex> lock(mu_);
    if (!ensure_connected_locked(true, err)) {
        return false;
    }
    MYSQL* mysql = static_cast<MYSQL*>(conn_);
    const int project_id = get_project_id_locked(project_key);
    if (project_id <= 0) {
        set_err(err, "Project not found: " + project_key);
        return false;
    }
    const std::string pid_s = std::to_string(project_id);

    MYSQL_RES* comp_res = query_store(
        mysql,
        "SELECT id, name, version, ecosystem FROM components WHERE project_id = " + pid_s + " ORDER BY id ASC",
        err);
    if (!comp_res) {
        return false;
    }
    const int num_rows = static_cast<int>(mysql_num_rows(comp_res));
    DependencyGraph* g = graph_create(std::max(64, num_rows + 16));
    if (!g) {
        mysql_free_result(comp_res);
        set_err(err, "graph_create failed");
        return false;
    }

    MYSQL_ROW row;
    while ((row = mysql_fetch_row(comp_res)) != nullptr) {
        graph_add_vertex(g,
                         safe_int(row[0]),
                         row[1] ? row[1] : "",
                         row[2] ? row[2] : "",
                         row[3] ? row[3] : "");
    }
    mysql_free_result(comp_res);

    MYSQL_RES* dep_res = query_store(
        mysql,
        "SELECT id, src_id, dst_id, dep_scope FROM dependencies WHERE project_id = " + pid_s + " ORDER BY id ASC",
        err);
    if (!dep_res) {
        graph_destroy(g);
        return false;
    }
    while ((row = mysql_fetch_row(dep_res)) != nullptr) {
        const std::string scope = safe_str(row[3]);
        graph_add_edge(g, safe_int(row[0]), safe_int(row[1]), safe_int(row[2]), scope == "RUNTIME");
    }
    mysql_free_result(dep_res);

    MYSQL_RES* vuln_res = query_store(
        mysql,
        "SELECT id, component_id, cve_id, cvss_score, severity, fixed_version FROM vulnerabilities WHERE project_id = " + pid_s + " ORDER BY id ASC",
        err);
    if (!vuln_res) {
        graph_destroy(g);
        return false;
    }
    while ((row = mysql_fetch_row(vuln_res)) != nullptr) {
        graph_add_vuln(g,
                       safe_int(row[0]),
                       safe_int(row[1]),
                       row[2] ? row[2] : "",
                       safe_double(row[3]),
                       row[4] ? row[4] : "MEDIUM",
                       row[5] ? row[5] : "");
    }
    mysql_free_result(vuln_res);

    *out_graph = g;
    return true;
}

std::vector<OsvQueryItem> DbManager::get_project_osv_items(const std::string& project_key) {
    std::lock_guard<std::mutex> lock(mu_);
    std::vector<OsvQueryItem> items;
    if (!ensure_connected_locked(true, nullptr)) {
        return items;
    }
    MYSQL* mysql = static_cast<MYSQL*>(conn_);
    const int project_id = get_project_id_locked(project_key);
    if (project_id <= 0) {
        return items;
    }
    const std::string sql =
        "SELECT id, name, version, ecosystem FROM components WHERE project_id = " +
        std::to_string(project_id) + " ORDER BY id ASC";
    MYSQL_RES* res = query_store(mysql, sql, nullptr);
    if (!res) {
        return items;
    }
    MYSQL_ROW row;
    while ((row = mysql_fetch_row(res)) != nullptr) {
        OsvQueryItem it;
        it.component_db_id = safe_int(row[0]);
        it.name = safe_str(row[1]);
        it.version = safe_str(row[2]);
        it.ecosystem = safe_str(row[3]);
        items.push_back(std::move(it));
    }
    mysql_free_result(res);
    return items;
}

int DbManager::upsert_osv_vulnerabilities(const std::string& project_key,
                                          const std::vector<OsvMatchedVuln>& vulns,
                                          std::string* err) {
    std::lock_guard<std::mutex> lock(mu_);
    if (!ensure_connected_locked(true, err)) {
        return -1;
    }
    MYSQL* mysql = static_cast<MYSQL*>(conn_);
    const int project_id = get_project_id_locked(project_key);
    if (project_id <= 0) {
        set_err(err, "Project not found: " + project_key);
        return -1;
    }
    if (vulns.empty()) {
        return 0;
    }

    const std::string pid_s = std::to_string(project_id);
    if (!exec_query(mysql, "START TRANSACTION", err)) {
        return -1;
    }

    int count = 0;
    for (const auto& v : vulns) {
        if (v.component_db_id <= 0 || v.cve_id.empty()) {
            continue;
        }
        const double cvss = std::max(0.0, std::min(10.0, v.cvss_score));
        const std::string sev = normalize_severity(v.severity, cvss);
        const std::string sql =
            "INSERT INTO vulnerabilities "
            "(project_id, cve_id, component_id, cvss_score, severity, fixed_version, description) VALUES (" +
            pid_s + ",'" + esc_sql(mysql, v.cve_id) + "'," +
            std::to_string(v.component_db_id) + "," +
            format_decimal(cvss, 1) + ",'" + sev + "','" +
            esc_sql(mysql, v.fixed_version) + "','" +
            esc_sql(mysql, v.description) + "') "
            "ON DUPLICATE KEY UPDATE "
            "cvss_score = VALUES(cvss_score), severity = VALUES(severity), "
            "fixed_version = VALUES(fixed_version), description = VALUES(description)";
        std::string qerr;
        if (!exec_query(mysql, sql, &qerr)) {
            mysql_query(mysql, "ROLLBACK");
            set_err(err, qerr);
            return -1;
        }
        ++count;
    }

    std::string qerr;
    if (!exec_query(mysql, "COMMIT", &qerr)) {
        mysql_query(mysql, "ROLLBACK");
        set_err(err, qerr);
        return -1;
    }
    return count;
}

nlohmann::json DbManager::list_components(const std::string& project_key, const std::string& q,
                                          int page, int size, const DependencyGraph* g) {
    page = std::max(1, page);
    size = std::max(1, std::min(500, size));
    nlohmann::json result = {
        {"total", 0},
        {"page", page},
        {"size", size},
        {"items", nlohmann::json::array()}
    };

    std::lock_guard<std::mutex> lock(mu_);
    if (!ensure_connected_locked(true, nullptr)) {
        return result;
    }
    MYSQL* mysql = static_cast<MYSQL*>(conn_);
    const int project_id = get_project_id_locked(project_key);
    if (project_id <= 0) {
        return result;
    }

    std::string where = "WHERE project_id = " + std::to_string(project_id);
    if (!q.empty()) {
        const std::string pat = "%" + esc_like(mysql, q) + "%";
        where += " AND (name LIKE '" + pat + "' OR version LIKE '" + pat + "' OR ecosystem LIKE '" + pat + "')";
    }

    MYSQL_RES* cnt_res = query_store(mysql, "SELECT COUNT(*) FROM components " + where, nullptr);
    if (!cnt_res) {
        return result;
    }
    int total = 0;
    MYSQL_ROW row = mysql_fetch_row(cnt_res);
    if (row && row[0]) {
        total = safe_int(row[0]);
    }
    mysql_free_result(cnt_res);
    result["total"] = total;

    const int offset = (page - 1) * size;
    const std::string sql =
        "SELECT id, name, version, ecosystem FROM components " + where +
        " ORDER BY id ASC LIMIT " + std::to_string(size) + " OFFSET " + std::to_string(offset);
    MYSQL_RES* res = query_store(mysql, sql, nullptr);
    if (!res) {
        return result;
    }

    std::vector<int> page_ids;
    std::vector<nlohmann::json> items;
    std::unordered_map<int, size_t> id_to_pos;
    while ((row = mysql_fetch_row(res)) != nullptr) {
        const int id = safe_int(row[0]);
        int in_deg = 0;
        int out_deg = 0;
        if (g) {
            const int gidx = graph_find_by_db_id(g, id);
            if (gidx >= 0) {
                in_deg = g->vertices[gidx].in_degree;
                out_deg = g->vertices[gidx].out_degree;
            }
        }
        nlohmann::json obj = {
            {"id", id},
            {"name", safe_str(row[1])},
            {"version", safe_str(row[2])},
            {"ecosystem", safe_str(row[3])},
            {"in_degree", in_deg},
            {"out_degree", out_deg},
            {"vulns", nlohmann::json::array()}
        };
        id_to_pos[id] = items.size();
        page_ids.push_back(id);
        items.push_back(std::move(obj));
    }
    mysql_free_result(res);

    if (!page_ids.empty()) {
        std::ostringstream id_list;
        for (size_t i = 0; i < page_ids.size(); ++i) {
            if (i > 0) id_list << ',';
            id_list << page_ids[i];
        }
        const std::string ids_str = id_list.str();

        // Fallback DB degree computation when caller passed g == nullptr
        if (!g) {
            MYSQL_RES* in_res = query_store(
                mysql,
                "SELECT dst_id, COUNT(*) FROM dependencies WHERE dst_id IN (" + ids_str + ") GROUP BY dst_id",
                nullptr);
            if (in_res) {
                while ((row = mysql_fetch_row(in_res)) != nullptr) {
                    const auto it = id_to_pos.find(safe_int(row[0]));
                    if (it != id_to_pos.end()) {
                        items[it->second]["in_degree"] = safe_int(row[1]);
                    }
                }
                mysql_free_result(in_res);
            }
            MYSQL_RES* out_res = query_store(
                mysql,
                "SELECT src_id, COUNT(*) FROM dependencies WHERE src_id IN (" + ids_str + ") GROUP BY src_id",
                nullptr);
            if (out_res) {
                while ((row = mysql_fetch_row(out_res)) != nullptr) {
                    const auto it = id_to_pos.find(safe_int(row[0]));
                    if (it != id_to_pos.end()) {
                        items[it->second]["out_degree"] = safe_int(row[1]);
                    }
                }
                mysql_free_result(out_res);
            }
        }

        // Attach vulnerabilities for each component on the current page
        const std::string vsql =
            "SELECT id, component_id, cve_id, cvss_score, severity, fixed_version "
            "FROM vulnerabilities WHERE component_id IN (" + ids_str + ") ORDER BY id ASC";
        MYSQL_RES* vres = query_store(mysql, vsql, nullptr);
        if (vres) {
            while ((row = mysql_fetch_row(vres)) != nullptr) {
                const int comp_id = safe_int(row[1]);
                const auto it = id_to_pos.find(comp_id);
                if (it != id_to_pos.end()) {
                    items[it->second]["vulns"].push_back({
                        {"id", safe_int(row[0])},
                        {"cve_id", safe_str(row[2])},
                        {"cvss_score", safe_double(row[3])},
                        {"severity", safe_str(row[4])},
                        {"fixed_version", safe_str(row[5])}
                    });
                }
            }
            mysql_free_result(vres);
        }
    }

    for (auto& obj : items) {
        result["items"].push_back(std::move(obj));
    }
    return result;
}

bool DbManager::add_component(const std::string& project_key, const std::string& name,
                              const std::string& version, const std::string& eco,
                              int* out_id, std::string* err) {
    if (name.empty() || version.empty()) {
        set_err(err, "Component name and version are required");
        return false;
    }
    std::lock_guard<std::mutex> lock(mu_);
    if (!ensure_connected_locked(true, err)) {
        return false;
    }
    MYSQL* mysql = static_cast<MYSQL*>(conn_);
    const int project_id = get_project_id_locked(project_key);
    if (project_id <= 0) {
        set_err(err, "Project not found: " + project_key);
        return false;
    }
    const std::string ecosystem = eco.empty() ? "Maven" : eco;
    const std::string sql =
        "INSERT INTO components (project_id, name, version, ecosystem) VALUES (" +
        std::to_string(project_id) + ",'" +
        esc_sql(mysql, name) + "','" +
        esc_sql(mysql, version) + "','" +
        esc_sql(mysql, ecosystem) + "')";
    if (!exec_query(mysql, sql, err)) {
        return false;
    }
    if (out_id) {
        *out_id = static_cast<int>(mysql_insert_id(mysql));
    }
    return true;
}

bool DbManager::delete_component(int comp_id, std::string* err) {
    if (comp_id <= 0) {
        set_err(err, "Invalid component id");
        return false;
    }
    std::lock_guard<std::mutex> lock(mu_);
    if (!ensure_connected_locked(true, err)) {
        return false;
    }
    MYSQL* mysql = static_cast<MYSQL*>(conn_);
    if (!exec_query(mysql, "DELETE FROM components WHERE id = " + std::to_string(comp_id), err)) {
        return false;
    }
    if (mysql_affected_rows(mysql) == 0) {
        set_err(err, "Component not found");
        return false;
    }
    return true;
}

nlohmann::json DbManager::list_dependencies(const std::string& project_key, const std::string& q, int page, int size) {
    page = std::max(1, page);
    size = std::max(1, std::min(500, size));
    nlohmann::json result = {
        {"total", 0},
        {"page", page},
        {"size", size},
        {"items", nlohmann::json::array()}
    };

    std::lock_guard<std::mutex> lock(mu_);
    if (!ensure_connected_locked(true, nullptr)) {
        return result;
    }
    MYSQL* mysql = static_cast<MYSQL*>(conn_);
    const int project_id = get_project_id_locked(project_key);
    if (project_id <= 0) {
        return result;
    }

    const std::string join_from =
        "FROM dependencies d "
        "JOIN components s ON d.src_id = s.id "
        "JOIN components t ON d.dst_id = t.id ";
    std::string where = "WHERE d.project_id = " + std::to_string(project_id);
    if (!q.empty()) {
        const std::string pat = "%" + esc_like(mysql, q) + "%";
        where += " AND (s.name LIKE '" + pat + "' OR s.version LIKE '" + pat +
                 "' OR t.name LIKE '" + pat + "' OR t.version LIKE '" + pat +
                 "' OR d.dep_scope LIKE '" + pat + "')";
    }

    MYSQL_RES* cnt_res = query_store(mysql, "SELECT COUNT(*) " + join_from + where, nullptr);
    if (!cnt_res) {
        return result;
    }
    MYSQL_ROW row = mysql_fetch_row(cnt_res);
    if (row && row[0]) {
        result["total"] = safe_int(row[0]);
    }
    mysql_free_result(cnt_res);

    const int offset = (page - 1) * size;
    const std::string sql =
        "SELECT d.id, d.src_id, s.name, s.version, d.dst_id, t.name, t.version, d.dep_scope " +
        join_from + where +
        " ORDER BY d.id ASC LIMIT " + std::to_string(size) + " OFFSET " + std::to_string(offset);
    MYSQL_RES* res = query_store(mysql, sql, nullptr);
    if (!res) {
        return result;
    }
    while ((row = mysql_fetch_row(res)) != nullptr) {
        result["items"].push_back({
            {"id", safe_int(row[0])},
            {"src_id", safe_int(row[1])},
            {"src_label", safe_str(row[2]) + "@" + safe_str(row[3])},
            {"dst_id", safe_int(row[4])},
            {"dst_label", safe_str(row[5]) + "@" + safe_str(row[6])},
            {"dep_scope", safe_str(row[7])}
        });
    }
    mysql_free_result(res);
    return result;
}

bool DbManager::add_dependency(const std::string& project_key, int src_id, int dst_id,
                               const std::string& dep_scope, int* out_id, std::string* err) {
    if (src_id <= 0 || dst_id <= 0 || src_id == dst_id) {
        set_err(err, "Invalid dependency src_id/dst_id");
        return false;
    }
    std::lock_guard<std::mutex> lock(mu_);
    if (!ensure_connected_locked(true, err)) {
        return false;
    }
    MYSQL* mysql = static_cast<MYSQL*>(conn_);
    const int project_id = get_project_id_locked(project_key);
    if (project_id <= 0) {
        set_err(err, "Project not found: " + project_key);
        return false;
    }
    {
        const std::string check_sql =
            "SELECT COUNT(*) FROM components WHERE project_id = " + std::to_string(project_id) +
            " AND id IN (" + std::to_string(src_id) + "," + std::to_string(dst_id) + ")";
        MYSQL_RES* cres = query_store(mysql, check_sql, err);
        if (!cres) {
            return false;
        }
        int found = 0;
        MYSQL_ROW row = mysql_fetch_row(cres);
        if (row && row[0]) {
            found = safe_int(row[0]);
        }
        mysql_free_result(cres);
        if (found != 2) {
            set_err(err, "Source and destination components must exist in project: " + project_key);
            return false;
        }
    }
    const std::string scope = (to_upper_ascii(dep_scope) == "DEV") ? "DEV" : "RUNTIME";
    const std::string sql =
        "INSERT INTO dependencies (project_id, src_id, dst_id, dep_scope) VALUES (" +
        std::to_string(project_id) + "," + std::to_string(src_id) + "," +
        std::to_string(dst_id) + ",'" + scope + "')";
    if (!exec_query(mysql, sql, err)) {
        return false;
    }
    if (out_id) {
        *out_id = static_cast<int>(mysql_insert_id(mysql));
    }
    return true;
}

bool DbManager::delete_dependency(int edge_id, std::string* err) {
    if (edge_id <= 0) {
        set_err(err, "Invalid dependency id");
        return false;
    }
    std::lock_guard<std::mutex> lock(mu_);
    if (!ensure_connected_locked(true, err)) {
        return false;
    }
    MYSQL* mysql = static_cast<MYSQL*>(conn_);
    if (!exec_query(mysql, "DELETE FROM dependencies WHERE id = " + std::to_string(edge_id), err)) {
        return false;
    }
    if (mysql_affected_rows(mysql) == 0) {
        set_err(err, "Dependency not found");
        return false;
    }
    return true;
}

nlohmann::json DbManager::list_vulnerabilities(const std::string& project_key, const std::string& q) {
    nlohmann::json items = nlohmann::json::array();
    std::lock_guard<std::mutex> lock(mu_);
    if (!ensure_connected_locked(true, nullptr)) {
        return items;
    }
    MYSQL* mysql = static_cast<MYSQL*>(conn_);
    const int project_id = get_project_id_locked(project_key);
    if (project_id <= 0) {
        return items;
    }

    std::string where = "WHERE v.project_id = " + std::to_string(project_id);
    if (!q.empty()) {
        const std::string pat = "%" + esc_like(mysql, q) + "%";
        where += " AND (v.cve_id LIKE '" + pat + "' OR c.name LIKE '" + pat +
                 "' OR c.version LIKE '" + pat + "' OR v.severity LIKE '" + pat +
                 "' OR v.description LIKE '" + pat + "')";
    }

    const std::string sql =
        "SELECT v.id, v.cve_id, v.component_id, c.name, c.version, c.ecosystem, "
        "       v.cvss_score, v.severity, v.fixed_version, v.description "
        "FROM vulnerabilities v "
        "JOIN components c ON v.component_id = c.id " +
        where + " ORDER BY v.cvss_score DESC, v.id ASC";
    MYSQL_RES* res = query_store(mysql, sql, nullptr);
    if (!res) {
        return items;
    }
    MYSQL_ROW row;
    while ((row = mysql_fetch_row(res)) != nullptr) {
        items.push_back({
            {"id", safe_int(row[0])},
            {"cve_id", safe_str(row[1])},
            {"component_id", safe_int(row[2])},
            {"component_label", safe_str(row[3]) + "@" + safe_str(row[4])},
            {"ecosystem", safe_str(row[5])},
            {"cvss_score", safe_double(row[6])},
            {"severity", safe_str(row[7])},
            {"fixed_version", safe_str(row[8])},
            {"description", safe_str(row[9])}
        });
    }
    mysql_free_result(res);
    return items;
}

bool DbManager::add_vulnerability(const std::string& project_key, int comp_id, const std::string& cve_id,
                                  double cvss, const std::string& sev, const std::string& fixed_ver,
                                  const std::string& desc, int* out_id, std::string* err) {
    if (comp_id <= 0 || cve_id.empty()) {
        set_err(err, "component_id and cve_id are required");
        return false;
    }
    std::lock_guard<std::mutex> lock(mu_);
    if (!ensure_connected_locked(true, err)) {
        return false;
    }
    MYSQL* mysql = static_cast<MYSQL*>(conn_);
    const int project_id = get_project_id_locked(project_key);
    if (project_id <= 0) {
        set_err(err, "Project not found: " + project_key);
        return false;
    }
    {
        const std::string check_sql =
            "SELECT id FROM components WHERE project_id = " + std::to_string(project_id) +
            " AND id = " + std::to_string(comp_id) + " LIMIT 1";
        MYSQL_RES* cres = query_store(mysql, check_sql, err);
        if (!cres) {
            return false;
        }
        const bool exists = (mysql_fetch_row(cres) != nullptr);
        mysql_free_result(cres);
        if (!exists) {
            set_err(err, "Component does not exist in project: " + project_key);
            return false;
        }
    }
    const double score = std::max(0.0, std::min(10.0, cvss));
    const std::string severity = normalize_severity(sev, score);
    const std::string sql =
        "INSERT INTO vulnerabilities "
        "(project_id, cve_id, component_id, cvss_score, severity, fixed_version, description) VALUES (" +
        std::to_string(project_id) + ",'" +
        esc_sql(mysql, cve_id) + "'," +
        std::to_string(comp_id) + "," +
        format_decimal(score, 1) + ",'" +
        severity + "','" +
        esc_sql(mysql, fixed_ver) + "','" +
        esc_sql(mysql, desc) + "')";
    if (!exec_query(mysql, sql, err)) {
        return false;
    }
    if (out_id) {
        *out_id = static_cast<int>(mysql_insert_id(mysql));
    }
    return true;
}

bool DbManager::delete_vulnerability(int vuln_id, std::string* err) {
    if (vuln_id <= 0) {
        set_err(err, "Invalid vulnerability id");
        return false;
    }
    std::lock_guard<std::mutex> lock(mu_);
    if (!ensure_connected_locked(true, err)) {
        return false;
    }
    MYSQL* mysql = static_cast<MYSQL*>(conn_);
    if (!exec_query(mysql, "DELETE FROM vulnerabilities WHERE id = " + std::to_string(vuln_id), err)) {
        return false;
    }
    if (mysql_affected_rows(mysql) == 0) {
        set_err(err, "Vulnerability not found");
        return false;
    }
    return true;
}

int DbManager::insert_scan_record(const std::string& project_key, const std::string& qtype,
                                  const std::string& qtarget, bool prune_dev,
                                  const PropagationReport& rep, int operator_id) {
    std::lock_guard<std::mutex> lock(mu_);
    if (!ensure_connected_locked(true, nullptr)) {
        return -1;
    }
    MYSQL* mysql = static_cast<MYSQL*>(conn_);
    const int project_id = get_project_id_locked(project_key);
    if (project_id <= 0 || operator_id <= 0) {
        return -1;
    }
    const std::string qt = (qtype == "component") ? "component" : "cve";
    const double vpss = std::max(0.0, std::min(10.0, rep.vpss_score));
    const std::string sql =
        "INSERT INTO scan_records "
        "(project_id, query_type, query_target, prune_dev, direct_cnt, trans_cnt, pruned_cnt, "
        " max_depth, vpss_score, operator_id) VALUES (" +
        std::to_string(project_id) + ",'" + qt + "','" + esc_sql(mysql, qtarget) + "'," +
        (prune_dev ? "1" : "0") + "," +
        std::to_string(rep.direct_cnt) + "," +
        std::to_string(rep.trans_cnt) + "," +
        std::to_string(rep.pruned_cnt) + "," +
        std::to_string(rep.max_depth) + "," +
        format_decimal(vpss, 2) + "," +
        std::to_string(operator_id) + ")";
    if (!exec_query(mysql, sql, nullptr)) {
        return -1;
    }
    return static_cast<int>(mysql_insert_id(mysql));
}

std::vector<ScanRecordRow> DbManager::list_scan_records(const std::string& project_key,
                                                        int operator_id, const std::string& role) {
    std::lock_guard<std::mutex> lock(mu_);
    std::vector<ScanRecordRow> out;
    if (!ensure_connected_locked(true, nullptr)) {
        return out;
    }
    MYSQL* mysql = static_cast<MYSQL*>(conn_);

    std::string where = "WHERE 1=1";
    if (!project_key.empty()) {
        where += " AND p.project_key = '" + esc_sql(mysql, project_key) + "'";
    }
    if (to_upper_ascii(role) != "ADMIN" && operator_id > 0) {
        where += " AND s.operator_id = " + std::to_string(operator_id);
    }

    const std::string sql =
        "SELECT s.id, p.project_key, s.query_type, s.query_target, s.prune_dev, "
        "       s.direct_cnt, s.trans_cnt, s.pruned_cnt, s.max_depth, s.vpss_score, "
        "       s.operator_id, u.username, s.scan_time "
        "FROM scan_records s "
        "JOIN projects p ON s.project_id = p.id "
        "JOIN users u ON s.operator_id = u.id " +
        where + " ORDER BY s.id DESC";
    MYSQL_RES* res = query_store(mysql, sql, nullptr);
    if (!res) {
        return out;
    }
    MYSQL_ROW row;
    while ((row = mysql_fetch_row(res)) != nullptr) {
        ScanRecordRow r;
        r.id = safe_int(row[0]);
        r.project_key = safe_str(row[1]);
        r.query_type = safe_str(row[2]);
        r.query_target = safe_str(row[3]);
        r.prune_dev = safe_int(row[4]) != 0;
        r.direct_cnt = safe_int(row[5]);
        r.trans_cnt = safe_int(row[6]);
        r.pruned_cnt = safe_int(row[7]);
        r.max_depth = safe_int(row[8]);
        r.vpss_score = safe_double(row[9]);
        r.operator_id = safe_int(row[10]);
        r.operator_name = safe_str(row[11]);
        r.scan_time = safe_str(row[12]);
        out.push_back(std::move(r));
    }
    mysql_free_result(res);
    return out;
}

bool DbManager::get_scan_record_by_id(int scan_id, ScanRecordRow* out_row) {
    if (scan_id <= 0) {
        return false;
    }
    std::lock_guard<std::mutex> lock(mu_);
    if (!ensure_connected_locked(true, nullptr)) {
        return false;
    }
    MYSQL* mysql = static_cast<MYSQL*>(conn_);
    const std::string sql =
        "SELECT s.id, p.project_key, s.query_type, s.query_target, s.prune_dev, "
        "       s.direct_cnt, s.trans_cnt, s.pruned_cnt, s.max_depth, s.vpss_score, "
        "       s.operator_id, u.username, s.scan_time "
        "FROM scan_records s "
        "JOIN projects p ON s.project_id = p.id "
        "JOIN users u ON s.operator_id = u.id "
        "WHERE s.id = " + std::to_string(scan_id) + " LIMIT 1";
    MYSQL_RES* res = query_store(mysql, sql, nullptr);
    if (!res) {
        return false;
    }
    bool found = false;
    MYSQL_ROW row = mysql_fetch_row(res);
    if (row) {
        if (out_row) {
            out_row->id = safe_int(row[0]);
            out_row->project_key = safe_str(row[1]);
            out_row->query_type = safe_str(row[2]);
            out_row->query_target = safe_str(row[3]);
            out_row->prune_dev = safe_int(row[4]) != 0;
            out_row->direct_cnt = safe_int(row[5]);
            out_row->trans_cnt = safe_int(row[6]);
            out_row->pruned_cnt = safe_int(row[7]);
            out_row->max_depth = safe_int(row[8]);
            out_row->vpss_score = safe_double(row[9]);
            out_row->operator_id = safe_int(row[10]);
            out_row->operator_name = safe_str(row[11]);
            out_row->scan_time = safe_str(row[12]);
        }
        found = true;
    }
    mysql_free_result(res);
    return found;
}
