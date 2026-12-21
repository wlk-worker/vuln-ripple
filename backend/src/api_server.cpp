#include "api_server.h"

#include "osv_client.h"
#include "sbom_parser.h"

#include <algorithm>
#include <chrono>
#include <filesystem>
#include <set>
#include <sstream>
#include <utility>
#include <vector>

#include "httplib.h"
#include "json.hpp"

namespace {

using json = nlohmann::json;

void send_json_ok(httplib::Response& res, const json& data) {
    json payload = {
        {"code", 200},
        {"msg", "ok"},
        {"data", data}
    };
    res.status = 200;
    res.set_content(payload.dump(), "application/json; charset=utf-8");
}

void send_json_err(httplib::Response& res, int status, const std::string& msg) {
    json payload = {
        {"code", status},
        {"msg", msg},
        {"data", nullptr}
    };
    res.status = status;
    res.set_content(payload.dump(), "application/json; charset=utf-8");
}

bool parse_json_body(const httplib::Request& req, json* out, std::string* err) {
    try {
        *out = json::parse(req.body);
        if (!out->is_object()) {
            if (err) *err = "JSON body must be an object";
            return false;
        }
        return true;
    } catch (const std::exception& e) {
        if (err) *err = std::string("Invalid JSON: ") + e.what();
        return false;
    }
}

bool parse_int_param(const std::string& s, int* out) {
    if (s.empty()) return false;
    try {
        size_t pos = 0;
        const int v = std::stoi(s, &pos);
        if (pos != s.size()) return false;
        *out = v;
        return true;
    } catch (...) {
        return false;
    }
}

std::string get_query_str(const httplib::Request& req, const std::string& key, const std::string& def = "") {
    if (req.has_param(key)) {
        return req.get_param_value(key);
    }
    return def;
}

std::string get_multipart_field(const httplib::Request& req, const std::string& key, const std::string& def = "") {
    if (req.has_file(key)) {
        return req.get_file_value(key).content;
    }
    if (req.has_param(key)) {
        return req.get_param_value(key);
    }
    return def;
}

bool parse_bool_str(const std::string& s, bool def = true) {
    if (s.empty()) return def;
    if (s == "true" || s == "1" || s == "TRUE" || s == "yes") return true;
    if (s == "false" || s == "0" || s == "FALSE" || s == "no") return false;
    return def;
}

std::string csv_escape(const std::string& field) {
    bool need_quotes = false;
    for (char c : field) {
        if (c == ',' || c == '"' || c == '\r' || c == '\n') {
            need_quotes = true;
            break;
        }
    }
    if (!need_quotes) return field;
    std::string out;
    out.reserve(field.size() + 2);
    out.push_back('"');
    for (char c : field) {
        if (c == '"') {
            out.push_back('"');
        }
        out.push_back(c);
    }
    out.push_back('"');
    return out;
}

std::string make_vertex_label(const ComponentVertex& v) {
    return std::string(v.name) + "@" + std::string(v.version);
}

int count_vertex_vulns(const ComponentVertex& v, double* out_max_cvss, std::string* out_fixed_ver) {
    int cnt = 0;
    double max_cvss = 0.0;
    std::string fixed;
    for (const VulnNode* vn = v.vuln_head; vn != nullptr; vn = vn->next) {
        ++cnt;
        if (vn->cvss_score > max_cvss) {
            max_cvss = vn->cvss_score;
        }
        if (fixed.empty() && vn->fixed_version[0] != '\0') {
            fixed = vn->fixed_version;
        }
    }
    if (out_max_cvss) *out_max_cvss = max_cvss;
    if (out_fixed_ver) *out_fixed_ver = fixed;
    return cnt;
}

std::string join_vertex_cves(const ComponentVertex& v) {
    std::string out;
    for (const VulnNode* vn = v.vuln_head; vn != nullptr; vn = vn->next) {
        if (!out.empty()) out += ";";
        out += vn->cve_id;
    }
    return out;
}

void set_cors_headers(httplib::Response& res) {
    res.set_header("Access-Control-Allow-Origin", "*");
    res.set_header("Access-Control-Allow-Headers", "Content-Type, Authorization");
    res.set_header("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS");
}

} // namespace

ApiServer::ApiServer(DbManager& db, const std::string& frontend_dir)
    : db_(db), frontend_dir_(frontend_dir), svr_(std::make_unique<httplib::Server>()) {}

ApiServer::~ApiServer() {
    stop();
    std::lock_guard<std::mutex> lock(mu_);
    for (auto& kv : graphs_) {
        graph_destroy(kv.second);
    }
    graphs_.clear();
}

DependencyGraph* ApiServer::get_graph_locked(const std::string& project_key) const {
    auto it = graphs_.find(project_key);
    return it == graphs_.end() ? nullptr : it->second;
}

bool ApiServer::reload_all_graphs(std::string* err) {
    const auto projects = db_.list_projects();
    std::map<std::string, DependencyGraph*> new_graphs;
    for (const auto& p : projects) {
        DependencyGraph* g = nullptr;
        std::string load_err;
        if (!db_.load_project_graph(p.project_key, &g, &load_err)) {
            for (auto& kv : new_graphs) {
                graph_destroy(kv.second);
            }
            if (err) *err = "Failed to load graph for project '" + p.project_key + "': " + load_err;
            return false;
        }
        new_graphs[p.project_key] = g;
    }

    std::lock_guard<std::mutex> lock(mu_);
    for (auto& kv : graphs_) {
        graph_destroy(kv.second);
    }
    graphs_ = std::move(new_graphs);
    // Invalidate all cached PropagationReports because vertex graph_idx values change after reload
    scan_cache_.clear();
    for (auto lit = latest_scan_by_project_.begin(); lit != latest_scan_by_project_.end();) {
        if (graphs_.find(lit->first) == graphs_.end()) {
            lit = latest_scan_by_project_.erase(lit);
        } else {
            ++lit;
        }
    }
    for (auto lit = latest_scan_by_project_user_.begin(); lit != latest_scan_by_project_user_.end();) {
        const size_t colon = lit->first.rfind(':');
        const std::string proj = (colon == std::string::npos) ? lit->first : lit->first.substr(0, colon);
        if (graphs_.find(proj) == graphs_.end()) {
            lit = latest_scan_by_project_user_.erase(lit);
        } else {
            ++lit;
        }
    }
    return true;
}

bool ApiServer::reload_project_graph(const std::string& project_key, std::string* err) {
    DependencyGraph* g = nullptr;
    if (!db_.load_project_graph(project_key, &g, err)) {
        return false;
    }
    std::lock_guard<std::mutex> lock(mu_);
    auto it = graphs_.find(project_key);
    if (it != graphs_.end()) {
        graph_destroy(it->second);
    }
    graphs_[project_key] = g;
    // Invalidate cached PropagationReports for this project because graph_idx values may shift
    for (auto sit = scan_cache_.begin(); sit != scan_cache_.end();) {
        if (sit->second.project_key == project_key) {
            sit = scan_cache_.erase(sit);
        } else {
            ++sit;
        }
    }
    return true;
}

bool ApiServer::ensure_scan_cached_locked(int scan_id, std::string* out_project_key,
                                          int* out_operator_id, PropagationReport* out_report,
                                          std::string* err) {
    auto it = scan_cache_.find(scan_id);
    if (it != scan_cache_.end()) {
        if (out_project_key) *out_project_key = it->second.project_key;
        if (out_operator_id) *out_operator_id = it->second.operator_id;
        if (out_report) *out_report = it->second.report;
        return true;
    }

    ScanRecordRow row{};
    if (!db_.get_scan_record_by_id(scan_id, &row)) {
        if (err) *err = "Scan record not found";
        return false;
    }

    DependencyGraph* g = get_graph_locked(row.project_key);
    if (!g) {
        if (err) *err = "Project graph not loaded: " + row.project_key;
        return false;
    }

    PropagationReport rep;
    if (!graph_analyze_propagation(g, row.query_type.c_str(), row.query_target.c_str(),
                                   row.prune_dev, 10, &rep, err)) {
        return false;
    }

    CachedScan cached;
    cached.project_key = row.project_key;
    cached.operator_id = row.operator_id;
    cached.report = rep;
    scan_cache_[scan_id] = std::move(cached);

    if (out_project_key) *out_project_key = row.project_key;
    if (out_operator_id) *out_operator_id = row.operator_id;
    if (out_report) *out_report = rep;
    return true;
}

void ApiServer::setup_routes() {
    // Allow CORS preflight for local frontend development
    svr_->Options(R"(/api/.*)", [](const httplib::Request&, httplib::Response& res) {
        set_cors_headers(res);
        res.status = 204;
    });

    svr_->set_post_routing_handler([](const httplib::Request& req, httplib::Response& res) {
        if (req.path.rfind("/api/", 0) == 0) {
            set_cors_headers(res);
        }
    });

    // Helper: authenticate request via Authorization: Bearer <token> (and ?token=<token> only when explicitly allowed)
    auto require_auth = [this](const httplib::Request& req, httplib::Response& res,
                               AuthSession* out_session, bool admin_only = false,
                               bool allow_query_token = false) -> bool {
        std::string token;
        if (req.has_header("Authorization")) {
            token = req.get_header_value("Authorization");
        } else if (allow_query_token && req.has_param("token")) {
            token = req.get_param_value("token");
        }
        AuthSession session;
        if (!sessions_.validate_token(token, &session)) {
            send_json_err(res, 401, "Unauthorized");
            return false;
        }
        if (admin_only && session.role != "ADMIN") {
            send_json_err(res, 403, "Forbidden: ADMIN role required");
            return false;
        }
        if (out_session) *out_session = session;
        return true;
    };

    // 1. POST /api/auth/login
    svr_->Post("/api/auth/login", [this](const httplib::Request& req, httplib::Response& res) {
        json body;
        std::string err;
        if (!parse_json_body(req, &body, &err)) {
            send_json_err(res, 400, err);
            return;
        }
        const std::string username = body.value("username", "");
        const std::string password = body.value("password", "");
        if (username.empty() || password.empty()) {
            send_json_err(res, 400, "Username and password are required");
            return;
        }
        int uid = 0;
        std::string role;
        if (!db_.authenticate_user(username, password, &uid, &role)) {
            send_json_err(res, 401, "Invalid username or password");
            return;
        }
        const std::string token = sessions_.create_session(uid, username, role);
        send_json_ok(res, {
            {"user_id", uid},
            {"username", username},
            {"role", role},
            {"token", token}
        });
    });

    // 2. GET /api/auth/me
    svr_->Get("/api/auth/me", [require_auth](const httplib::Request& req, httplib::Response& res) {
        AuthSession session;
        if (!require_auth(req, res, &session, false)) return;
        send_json_ok(res, {
            {"user_id", session.user_id},
            {"username", session.username},
            {"role", session.role}
        });
    });

    // 3. GET /api/projects
    svr_->Get("/api/projects", [this, require_auth](const httplib::Request& req, httplib::Response& res) {
        AuthSession session;
        if (!require_auth(req, res, &session, false)) return;
        const auto projects = db_.list_projects();
        json arr = json::array();
        std::lock_guard<std::mutex> lock(mu_);
        for (const auto& p : projects) {
            long long hash_insertions = 0;
            long long hash_collisions = 0;
            double avg_bucket_len = 0.0;
            if (const DependencyGraph* g = get_graph_locked(p.project_key)) {
                hash_insertions = g->hash_insertions;
                hash_collisions = g->hash_collisions;
                avg_bucket_len = graph_avg_bucket_len(g);
            }
            arr.push_back({
                {"id", p.id},
                {"project_key", p.project_key},
                {"name", p.name},
                {"source_type", p.source_type},
                {"description", p.description},
                {"created_at", p.created_at},
                {"comp_count", p.comp_count},
                {"edge_count", p.edge_count},
                {"vuln_count", p.vuln_count},
                {"hash_buckets", HASH_BUCKETS},
                {"hash_insertions", hash_insertions},
                {"hash_collisions", hash_collisions},
                {"avg_bucket_len", avg_bucket_len}
            });
        }
        send_json_ok(res, arr);
    });

    // 4. POST /api/projects/import (ADMIN)
    svr_->Post("/api/projects/import", [this, require_auth](const httplib::Request& req, httplib::Response& res) {
        AuthSession session;
        if (!require_auth(req, res, &session, true)) return;

        std::string project_key;
        std::string name;
        std::string description;
        bool overwrite = true;
        ParsedSBOM sbom;
        std::string err;
        bool parsed = false;

        const std::string content_type = req.get_header_value("Content-Type");
        const bool is_multipart = content_type.find("multipart/form-data") != std::string::npos || req.is_multipart_form_data();

        if (is_multipart) {
            project_key = get_multipart_field(req, "project_key");
            name = get_multipart_field(req, "name");
            description = get_multipart_field(req, "description");
            overwrite = parse_bool_str(get_multipart_field(req, "overwrite", "true"), true);

            if (req.has_file("file")) {
                const auto f = req.get_file_value("file");
                parsed = parse_auto_sbom_file(f.filename, f.content, &sbom, &err);
            } else if (req.has_file("nodes_file") && req.has_file("edges_file")) {
                const auto nodes_f = req.get_file_value("nodes_file");
                const auto edges_f = req.get_file_value("edges_file");
                const std::string vulns_content = req.has_file("vulns_file") ? req.get_file_value("vulns_file").content : "";
                parsed = parse_csv_bundle(nodes_f.content, edges_f.content, vulns_content, &sbom, &err);
            } else {
                send_json_err(res, 400, "Missing upload file ('file' or 'nodes_file'+'edges_file')");
                return;
            }
        } else {
            json body;
            if (!parse_json_body(req, &body, &err)) {
                send_json_err(res, 400, err);
                return;
            }
            project_key = body.value("project_key", "");
            name = body.value("name", "");
            description = body.value("description", "");
            overwrite = body.value("overwrite", true);

            if (body.contains("nodes_csv") && body.contains("edges_csv")) {
                const std::string nodes_csv = body.value("nodes_csv", "");
                const std::string edges_csv = body.value("edges_csv", "");
                const std::string vulns_csv = body.value("vulns_csv", "");
                parsed = parse_csv_bundle(nodes_csv, edges_csv, vulns_csv, &sbom, &err);
            } else if (body.contains("content")) {
                const std::string filename = body.value("filename", "package-lock.json");
                const std::string content = body.value("content", "");
                parsed = parse_auto_sbom_file(filename, content, &sbom, &err);
            } else {
                send_json_err(res, 400, "Missing 'content' or 'nodes_csv'/'edges_csv'");
                return;
            }
        }

        if (project_key.empty()) {
            send_json_err(res, 400, "project_key is required");
            return;
        }
        if (name.empty()) {
            name = project_key;
        }
        if (!parsed) {
            send_json_err(res, 400, err.empty() ? "Failed to parse SBOM file" : err);
            return;
        }

        const auto t0 = std::chrono::steady_clock::now();
        int proj_id = 0;
        if (!db_.import_project_sbom(project_key, name, description, sbom, overwrite, &proj_id, &err)) {
            send_json_err(res, 400, err.empty() ? "Failed to import project" : err);
            return;
        }
        if (!reload_project_graph(project_key, &err)) {
            send_json_err(res, 500, err);
            return;
        }
        const auto t1 = std::chrono::steady_clock::now();
        const double build_time_ms = std::chrono::duration<double, std::milli>(t1 - t0).count();

        long long hash_collisions = 0;
        {
            std::lock_guard<std::mutex> lock(mu_);
            if (const DependencyGraph* g = get_graph_locked(project_key)) {
                hash_collisions = g->hash_collisions;
            }
        }

        send_json_ok(res, {
            {"project_key", project_key},
            {"source_type", sbom.detected_source_type},
            {"comp_count", static_cast<int>(sbom.components.size())},
            {"edge_count", static_cast<int>(sbom.dependencies.size())},
            {"vuln_count", static_cast<int>(sbom.vulnerabilities.size())},
            {"build_time_ms", build_time_ms},
            {"hash_collisions", hash_collisions}
        });
    });

    // 5. DELETE /api/projects/:key (ADMIN)
    svr_->Delete(R"(/api/projects/([^/]+))", [this, require_auth](const httplib::Request& req, httplib::Response& res) {
        AuthSession session;
        if (!require_auth(req, res, &session, true)) return;
        const std::string key = req.matches[1].str();
        if (key == "demo") {
            send_json_err(res, 400, "Built-in demo project cannot be deleted");
            return;
        }
        std::string err;
        if (!db_.delete_project(key, &err)) {
            send_json_err(res, err.find("not found") != std::string::npos ? 404 : 400, err);
            return;
        }
        {
            std::lock_guard<std::mutex> lock(mu_);
            auto it = graphs_.find(key);
            if (it != graphs_.end()) {
                graph_destroy(it->second);
                graphs_.erase(it);
            }
            latest_scan_by_project_.erase(key);
            const std::string user_prefix = key + ":";
            for (auto lit = latest_scan_by_project_user_.begin(); lit != latest_scan_by_project_user_.end();) {
                if (lit->first.rfind(user_prefix, 0) == 0) {
                    lit = latest_scan_by_project_user_.erase(lit);
                } else {
                    ++lit;
                }
            }
            for (auto sit = scan_cache_.begin(); sit != scan_cache_.end();) {
                if (sit->second.project_key == key) {
                    sit = scan_cache_.erase(sit);
                } else {
                    ++sit;
                }
            }
        }
        send_json_ok(res, {{"deleted", true}, {"project_key", key}});
    });

    // 6. POST /api/projects/:key/sync-osv (ADMIN)
    svr_->Post(R"(/api/projects/([^/]+)/sync-osv)", [this, require_auth](const httplib::Request& req, httplib::Response& res) {
        AuthSession session;
        if (!require_auth(req, res, &session, true)) return;
        const std::string key = req.matches[1].str();
        ProjectRecord proj{};
        if (!db_.get_project_by_key(key, &proj)) {
            send_json_err(res, 404, "Project not found: " + key);
            return;
        }
        const auto items = db_.get_project_osv_items(key);
        std::vector<OsvMatchedVuln> matched;
        std::string err;
        if (!sync_vulnerabilities_from_osv(items, &matched, &err)) {
            send_json_err(res, 500, err.empty() ? "OSV sync failed" : err);
            return;
        }
        const int upserted = db_.upsert_osv_vulnerabilities(key, matched, &err);
        if (upserted < 0) {
            send_json_err(res, 500, err.empty() ? "Failed to upsert OSV vulnerabilities" : err);
            return;
        }
        if (!reload_project_graph(key, &err)) {
            send_json_err(res, 500, err);
            return;
        }
        send_json_ok(res, {
            {"project_key", key},
            {"queried_components", static_cast<int>(items.size())},
            {"matched_vulns", upserted}
        });
    });

    // 7. GET /api/components?project=demo&q=&page=1&size=20
    svr_->Get("/api/components", [this, require_auth](const httplib::Request& req, httplib::Response& res) {
        AuthSession session;
        if (!require_auth(req, res, &session, false)) return;
        const std::string project = get_query_str(req, "project", "demo");
        const std::string q = get_query_str(req, "q", "");
        int page = 1;
        int size = 20;
        parse_int_param(get_query_str(req, "page", "1"), &page);
        parse_int_param(get_query_str(req, "size", "20"), &size);

        std::lock_guard<std::mutex> lock(mu_);
        const DependencyGraph* g = get_graph_locked(project);
        send_json_ok(res, db_.list_components(project, q, page, size, g));
    });

    // 8. POST /api/components (ADMIN)
    svr_->Post("/api/components", [this, require_auth](const httplib::Request& req, httplib::Response& res) {
        AuthSession session;
        if (!require_auth(req, res, &session, true)) return;
        json body;
        std::string err;
        if (!parse_json_body(req, &body, &err)) {
            send_json_err(res, 400, err);
            return;
        }
        const std::string project = body.value("project", "demo");
        const std::string name = body.value("name", "");
        const std::string version = body.value("version", "");
        const std::string eco = body.value("ecosystem", "npm");
        if (name.empty() || version.empty()) {
            send_json_err(res, 400, "name and version are required");
            return;
        }
        int id = 0;
        if (!db_.add_component(project, name, version, eco, &id, &err)) {
            send_json_err(res, 400, err);
            return;
        }
        if (!reload_project_graph(project, &err)) {
            send_json_err(res, 500, err);
            return;
        }
        send_json_ok(res, {{"id", id}});
    });

    // 9. DELETE /api/components/:id (ADMIN)
    svr_->Delete(R"(/api/components/(\d+))", [this, require_auth](const httplib::Request& req, httplib::Response& res) {
        AuthSession session;
        if (!require_auth(req, res, &session, true)) return;
        int id = 0;
        if (!parse_int_param(req.matches[1].str(), &id)) {
            send_json_err(res, 400, "Invalid component id");
            return;
        }
        std::string err;
        if (!db_.delete_component(id, &err)) {
            send_json_err(res, 400, err);
            return;
        }
        if (!reload_all_graphs(&err)) {
            send_json_err(res, 500, err);
            return;
        }
        send_json_ok(res, {{"deleted", true}});
    });

    // 10. GET /api/dependencies?project=demo&q=&page=1&size=20
    svr_->Get("/api/dependencies", [this, require_auth](const httplib::Request& req, httplib::Response& res) {
        AuthSession session;
        if (!require_auth(req, res, &session, false)) return;
        const std::string project = get_query_str(req, "project", "demo");
        const std::string q = get_query_str(req, "q", "");
        int page = 1;
        int size = 20;
        parse_int_param(get_query_str(req, "page", "1"), &page);
        parse_int_param(get_query_str(req, "size", "20"), &size);
        send_json_ok(res, db_.list_dependencies(project, q, page, size));
    });

    // 11. POST /api/dependencies (ADMIN)
    svr_->Post("/api/dependencies", [this, require_auth](const httplib::Request& req, httplib::Response& res) {
        AuthSession session;
        if (!require_auth(req, res, &session, true)) return;
        json body;
        std::string err;
        if (!parse_json_body(req, &body, &err)) {
            send_json_err(res, 400, err);
            return;
        }
        const std::string project = body.value("project", "demo");
        const int src_id = body.value("src_id", 0);
        const int dst_id = body.value("dst_id", 0);
        const std::string dep_scope = body.value("dep_scope", "RUNTIME");
        if (src_id <= 0 || dst_id <= 0) {
            send_json_err(res, 400, "src_id and dst_id must be positive integers");
            return;
        }
        int id = 0;
        if (!db_.add_dependency(project, src_id, dst_id, dep_scope, &id, &err)) {
            send_json_err(res, 400, err);
            return;
        }
        if (!reload_project_graph(project, &err)) {
            send_json_err(res, 500, err);
            return;
        }
        send_json_ok(res, {{"id", id}});
    });

    // 12. DELETE /api/dependencies/:id (ADMIN)
    svr_->Delete(R"(/api/dependencies/(\d+))", [this, require_auth](const httplib::Request& req, httplib::Response& res) {
        AuthSession session;
        if (!require_auth(req, res, &session, true)) return;
        int id = 0;
        if (!parse_int_param(req.matches[1].str(), &id)) {
            send_json_err(res, 400, "Invalid dependency id");
            return;
        }
        std::string err;
        if (!db_.delete_dependency(id, &err)) {
            send_json_err(res, 400, err);
            return;
        }
        if (!reload_all_graphs(&err)) {
            send_json_err(res, 500, err);
            return;
        }
        send_json_ok(res, {{"deleted", true}});
    });

    // 13. GET /api/vulnerabilities?project=demo&q=
    svr_->Get("/api/vulnerabilities", [this, require_auth](const httplib::Request& req, httplib::Response& res) {
        AuthSession session;
        if (!require_auth(req, res, &session, false)) return;
        const std::string project = get_query_str(req, "project", "demo");
        const std::string q = get_query_str(req, "q", "");
        send_json_ok(res, db_.list_vulnerabilities(project, q));
    });

    // 14. POST /api/vulnerabilities (ADMIN)
    svr_->Post("/api/vulnerabilities", [this, require_auth](const httplib::Request& req, httplib::Response& res) {
        AuthSession session;
        if (!require_auth(req, res, &session, true)) return;
        json body;
        std::string err;
        if (!parse_json_body(req, &body, &err)) {
            send_json_err(res, 400, err);
            return;
        }
        const std::string project = body.value("project", "demo");
        const int comp_id = body.value("component_id", 0);
        const std::string cve_id = body.value("cve_id", "");
        const double cvss = body.value("cvss_score", 0.0);
        const std::string severity = body.value("severity", "HIGH");
        const std::string fixed_ver = body.value("fixed_version", "");
        const std::string desc = body.value("description", "");
        if (comp_id <= 0 || cve_id.empty()) {
            send_json_err(res, 400, "component_id and cve_id are required");
            return;
        }
        int id = 0;
        if (!db_.add_vulnerability(project, comp_id, cve_id, cvss, severity, fixed_ver, desc, &id, &err)) {
            send_json_err(res, 400, err);
            return;
        }
        if (!reload_project_graph(project, &err)) {
            send_json_err(res, 500, err);
            return;
        }
        send_json_ok(res, {{"id", id}});
    });

    // 15. DELETE /api/vulnerabilities/:id (ADMIN)
    svr_->Delete(R"(/api/vulnerabilities/(\d+))", [this, require_auth](const httplib::Request& req, httplib::Response& res) {
        AuthSession session;
        if (!require_auth(req, res, &session, true)) return;
        int id = 0;
        if (!parse_int_param(req.matches[1].str(), &id)) {
            send_json_err(res, 400, "Invalid vulnerability id");
            return;
        }
        std::string err;
        if (!db_.delete_vulnerability(id, &err)) {
            send_json_err(res, 400, err);
            return;
        }
        if (!reload_all_graphs(&err)) {
            send_json_err(res, 500, err);
            return;
        }
        send_json_ok(res, {{"deleted", true}});
    });

    // 16. GET /api/graph/global?project=demo
    svr_->Get("/api/graph/global", [this, require_auth](const httplib::Request& req, httplib::Response& res) {
        AuthSession session;
        if (!require_auth(req, res, &session, false)) return;
        const std::string project = get_query_str(req, "project", "demo");

        std::lock_guard<std::mutex> lock(mu_);
        const DependencyGraph* g = get_graph_locked(project);
        if (!g) {
            send_json_err(res, 404, "Project not found: " + project);
            return;
        }

        json nodes = json::array();
        json links = json::array();
        for (int i = 0; i < g->num_vertices; ++i) {
            const ComponentVertex& v = g->vertices[i];
            double max_cvss = 0.0;
            const int vuln_cnt = count_vertex_vulns(v, &max_cvss, nullptr);
            nodes.push_back({
                {"id", v.db_id},
                {"label", make_vertex_label(v)},
                {"name", v.name},
                {"version", v.version},
                {"ecosystem", v.ecosystem},
                {"in_degree", v.in_degree},
                {"out_degree", v.out_degree},
                {"vuln_count", vuln_cnt},
                {"max_cvss", max_cvss},
                {"depth", -1},
                {"status", "SAFE"},
                {"parent_id", -1}
            });

            // Reverse adjacency list: dst (v) -> src (target_idx), matching force-graph particle flow
            for (const EdgeNode* e = v.rev_head; e != nullptr; e = e->next) {
                const ComponentVertex& src_v = g->vertices[e->target_idx];
                links.push_back({
                    {"id", e->edge_db_id},
                    {"source", v.db_id},
                    {"target", src_v.db_id},
                    {"dep_src_id", src_v.db_id},
                    {"dep_dst_id", v.db_id},
                    {"is_runtime", e->is_runtime != 0},
                    {"is_propagation_edge", false},
                    {"is_pruned", false}
                });
            }
        }

        send_json_ok(res, {
            {"project", project},
            {"stats", {
                {"num_vertices", g->num_vertices},
                {"num_edges", g->num_edges},
                {"hash_buckets", HASH_BUCKETS},
                {"hash_insertions", g->hash_insertions},
                {"hash_collisions", g->hash_collisions},
                {"avg_bucket_len", graph_avg_bucket_len(g)}
            }},
            {"nodes", nodes},
            {"links", links}
        });
    });

    // 17. POST /api/analyze/propagate
    svr_->Post("/api/analyze/propagate", [this, require_auth](const httplib::Request& req, httplib::Response& res) {
        AuthSession session;
        if (!require_auth(req, res, &session, false)) return;
        json body;
        std::string err;
        if (!parse_json_body(req, &body, &err)) {
            send_json_err(res, 400, err);
            return;
        }
        const std::string project = body.value("project", "demo");
        const std::string query_type = body.value("query_type", "cve");
        const std::string query_value = body.value("query_value", "");
        const bool prune_dev = body.value("prune_dev", true);
        if (query_value.empty()) {
            send_json_err(res, 400, "query_value is required");
            return;
        }

        PropagationReport rep;
        json nodes = json::array();
        json links = json::array();
        int scan_id = 0;

        {
            std::lock_guard<std::mutex> lock(mu_);
            const DependencyGraph* g = get_graph_locked(project);
            if (!g) {
                send_json_err(res, 404, "Project not found: " + project);
                return;
            }
            if (!graph_analyze_propagation(g, query_type.c_str(), query_value.c_str(),
                                           prune_dev, 10, &rep, &err)) {
                send_json_err(res, 404, err.empty() ? "Propagation analysis failed" : err);
                return;
            }

            for (const auto& nr : rep.nodes) {
                const ComponentVertex& v = g->vertices[nr.graph_idx];
                std::string fixed_ver;
                const int vuln_cnt = count_vertex_vulns(v, nullptr, &fixed_ver);
                nodes.push_back({
                    {"id", v.db_id},
                    {"label", make_vertex_label(v)},
                    {"name", v.name},
                    {"version", v.version},
                    {"ecosystem", v.ecosystem},
                    {"in_degree", v.in_degree},
                    {"out_degree", v.out_degree},
                    {"vuln_count", vuln_cnt},
                    {"fixed_version", fixed_ver},
                    {"depth", nr.depth},
                    {"status", nr.status},
                    {"parent_id", nr.parent_db_id}
                });
            }

            for (const auto& lr : rep.links) {
                links.push_back({
                    {"id", lr.edge_db_id},
                    {"source", lr.source_db_id},
                    {"target", lr.target_db_id},
                    {"dep_src_id", lr.target_db_id},
                    {"dep_dst_id", lr.source_db_id},
                    {"is_runtime", lr.is_runtime},
                    {"is_propagation_edge", lr.is_propagation_edge},
                    {"is_pruned", lr.is_pruned}
                });
            }

            scan_id = db_.insert_scan_record(project, query_type, query_value, prune_dev, rep, session.user_id);
            if (scan_id > 0) {
                scan_cache_[scan_id] = CachedScan{project, session.user_id, rep};
                latest_scan_by_project_[project] = scan_id;
                latest_scan_by_project_user_[project + ":" + std::to_string(session.user_id)] = scan_id;
            }
        }

        json topo_levels = json::array();
        for (const auto& lvl : rep.topo_levels) {
            json lvl_nodes = json::array();
            for (const auto& item : lvl.nodes) {
                lvl_nodes.push_back({
                    {"id", item.db_id},
                    {"label", item.label},
                    {"fixed_version", item.fixed_version}
                });
            }
            topo_levels.push_back({
                {"step", lvl.step},
                {"is_cycle_group", lvl.is_cycle_group},
                {"nodes", lvl_nodes}
            });
        }

        json hubs = json::array();
        for (const auto& h : rep.top_k_hubs) {
            hubs.push_back({
                {"id", h.db_id},
                {"label", h.label},
                {"depth", h.depth},
                {"downstream_cnt", h.downstream_cnt},
                {"impact_share_pct", h.impact_share_pct}
            });
        }

        send_json_ok(res, {
            {"scan_id", scan_id},
            {"summary", {
                {"target_label", rep.target_label},
                {"direct_cnt", rep.direct_cnt},
                {"trans_cnt", rep.trans_cnt},
                {"pruned_cnt", rep.pruned_cnt},
                {"max_depth", rep.max_depth},
                {"avg_depth", rep.avg_depth},
                {"vpss_score", rep.vpss_score}
            }},
            {"nodes", nodes},
            {"links", links},
            {"remediation_plan", {
                {"has_cycle", rep.has_cycle},
                {"cycle_nodes", rep.cycle_nodes},
                {"topo_levels", topo_levels}
            }},
            {"top_k_hubs", hubs}
        });
    });

    // 18. GET /api/analyze/path?project=demo&target_id=205&scan_id=15
    svr_->Get("/api/analyze/path", [this, require_auth](const httplib::Request& req, httplib::Response& res) {
        AuthSession session;
        if (!require_auth(req, res, &session, false)) return;

        const std::string project_param = get_query_str(req, "project", "demo");
        int target_id = 0;
        if (!parse_int_param(get_query_str(req, "target_id", ""), &target_id) || target_id <= 0) {
            send_json_err(res, 400, "Valid target_id is required");
            return;
        }

        int scan_id = 0;
        const bool has_scan_id = parse_int_param(get_query_str(req, "scan_id", ""), &scan_id) && scan_id > 0;

        std::lock_guard<std::mutex> lock(mu_);
        if (!has_scan_id) {
            const std::string user_key = project_param + ":" + std::to_string(session.user_id);
            auto ulit = latest_scan_by_project_user_.find(user_key);
            if (ulit != latest_scan_by_project_user_.end()) {
                scan_id = ulit->second;
            } else if (session.role == "ADMIN") {
                auto lit = latest_scan_by_project_.find(project_param);
                if (lit == latest_scan_by_project_.end()) {
                    send_json_err(res, 404, "No cached scan found for project: " + project_param);
                    return;
                }
                scan_id = lit->second;
            } else {
                send_json_err(res, 404, "No cached scan found for project: " + project_param);
                return;
            }
        }

        std::string scan_project;
        int scan_operator_id = 0;
        PropagationReport rep;
        std::string err;
        if (!ensure_scan_cached_locked(scan_id, &scan_project, &scan_operator_id, &rep, &err)) {
            send_json_err(res, 404, err);
            return;
        }
        if (session.role != "ADMIN" && scan_operator_id != session.user_id) {
            send_json_err(res, 403, "Forbidden: scan belongs to another user");
            return;
        }
        const DependencyGraph* g = get_graph_locked(scan_project);
        if (!g) {
            send_json_err(res, 404, "Project graph not loaded: " + scan_project);
            return;
        }

        const std::vector<int> path_ids = graph_reconstruct_shortest_path(rep, target_id);
        json path_labels = json::array();
        for (int nid : path_ids) {
            const int idx = graph_find_by_db_id(g, nid);
            if (idx >= 0) {
                path_labels.push_back(make_vertex_label(g->vertices[idx]));
            } else {
                path_labels.push_back(std::to_string(nid));
            }
        }

        json path_edge_ids = json::array();
        for (size_t i = 0; i + 1 < path_ids.size(); ++i) {
            const int u = path_ids[i];
            const int v = path_ids[i + 1];
            for (const auto& lr : rep.links) {
                if (lr.source_db_id == u && lr.target_db_id == v) {
                    path_edge_ids.push_back(lr.edge_db_id);
                    break;
                }
            }
        }

        const int hop_count = path_ids.empty() ? -1 : static_cast<int>(path_ids.size()) - 1;
        send_json_ok(res, {
            {"target_id", target_id},
            {"hop_count", hop_count},
            {"path_node_ids", path_ids},
            {"path_labels", path_labels},
            {"path_edge_ids", path_edge_ids}
        });
    });

    // 19. GET /api/analyze/export?scan_id=15 (Bearer header OR ?token=...)
    svr_->Get("/api/analyze/export", [this, require_auth](const httplib::Request& req, httplib::Response& res) {
        AuthSession session;
        if (!require_auth(req, res, &session, false, true)) return;

        int scan_id = 0;
        if (!parse_int_param(get_query_str(req, "scan_id", ""), &scan_id) || scan_id <= 0) {
            send_json_err(res, 400, "Valid scan_id is required");
            return;
        }

        std::string scan_project;
        int scan_operator_id = 0;
        PropagationReport rep;
        std::string err;
        std::string csv;

        {
            std::lock_guard<std::mutex> lock(mu_);
            if (!ensure_scan_cached_locked(scan_id, &scan_project, &scan_operator_id, &rep, &err)) {
                send_json_err(res, 404, err);
                return;
            }
            if (session.role != "ADMIN" && scan_operator_id != session.user_id) {
                send_json_err(res, 403, "Forbidden: scan belongs to another user");
                return;
            }
            const DependencyGraph* g = get_graph_locked(scan_project);
            if (!g) {
                send_json_err(res, 404, "Project graph not loaded: " + scan_project);
                return;
            }

            // Collect affected nodes (depth >= 0) sorted by depth then db_id
            std::vector<const PropagationNodeResult*> affected;
            affected.reserve(rep.nodes.size());
            for (const auto& nr : rep.nodes) {
                if (nr.depth >= 0) {
                    affected.push_back(&nr);
                }
            }
            std::sort(affected.begin(), affected.end(),
                      [](const PropagationNodeResult* a, const PropagationNodeResult* b) {
                          if (a->depth != b->depth) return a->depth < b->depth;
                          return a->db_id < b->db_id;
                      });

            std::ostringstream oss;
            // UTF-8 BOM for Excel Chinese compatibility
            oss << "\xEF\xBB\xBF";
            oss << u8"组件ID,组件名称,当前版本,生态,风险状态,传播跳数,最短暴露链,关联CVE,建议修复版本\r\n";

            for (const auto* nr : affected) {
                const int vidx = graph_find_by_db_id(g, nr->db_id);
                if (vidx < 0 || vidx >= g->num_vertices) {
                    continue;
                }
                const ComponentVertex& v = g->vertices[vidx];
                const std::vector<int> path_ids = graph_reconstruct_shortest_path(rep, v.db_id);
                std::string chain;
                for (size_t i = 0; i < path_ids.size(); ++i) {
                    if (i > 0) chain += " -> ";
                    const int idx = graph_find_by_db_id(g, path_ids[i]);
                    chain += (idx >= 0) ? make_vertex_label(g->vertices[idx]) : std::to_string(path_ids[i]);
                }
                std::string fixed_ver;
                count_vertex_vulns(v, nullptr, &fixed_ver);
                const std::string cves = join_vertex_cves(v);

                oss << v.db_id << ","
                    << csv_escape(v.name) << ","
                    << csv_escape(v.version) << ","
                    << csv_escape(v.ecosystem) << ","
                    << csv_escape(nr->status ? nr->status : "SAFE") << ","
                    << nr->depth << ","
                    << csv_escape(chain) << ","
                    << csv_escape(cves) << ","
                    << csv_escape(fixed_ver) << "\r\n";
            }
            csv = oss.str();
        }

        res.status = 200;
        res.set_header("Content-Disposition",
                       "attachment; filename=\"impact_report_" + std::to_string(scan_id) + ".csv\"");
        res.set_content(csv, "text/csv; charset=utf-8");
    });

    // 20. GET /api/scans?project=demo
    svr_->Get("/api/scans", [this, require_auth](const httplib::Request& req, httplib::Response& res) {
        AuthSession session;
        if (!require_auth(req, res, &session, false)) return;
        const std::string project = get_query_str(req, "project", "");
        const auto rows = db_.list_scan_records(project, session.user_id, session.role);
        json arr = json::array();
        for (const auto& r : rows) {
            arr.push_back({
                {"id", r.id},
                {"project_key", r.project_key},
                {"query_type", r.query_type},
                {"query_target", r.query_target},
                {"prune_dev", r.prune_dev},
                {"direct_cnt", r.direct_cnt},
                {"trans_cnt", r.trans_cnt},
                {"pruned_cnt", r.pruned_cnt},
                {"max_depth", r.max_depth},
                {"vpss_score", r.vpss_score},
                {"operator_name", r.operator_name},
                {"scan_time", r.scan_time}
            });
        }
        send_json_ok(res, arr);
    });

    // 21. POST /api/benchmark/run
    svr_->Post("/api/benchmark/run", [require_auth](const httplib::Request& req, httplib::Response& res) {
        AuthSession session;
        if (!require_auth(req, res, &session, false)) return;
        std::vector<int> scales = {1000, 5000, 10000, 20000, 50000};
        if (!req.body.empty()) {
            json body;
            std::string err;
            if (!parse_json_body(req, &body, &err)) {
                send_json_err(res, 400, err);
                return;
            }
            if (body.contains("scales") && body["scales"].is_array() && !body["scales"].empty()) {
                scales.clear();
                for (const auto& s : body["scales"]) {
                    if (s.is_number_integer()) {
                        const int v = s.get<int>();
                        if (v > 0 && v <= 200000) {
                            scales.push_back(v);
                        }
                    }
                }
                if (scales.empty()) {
                    send_json_err(res, 400, "scales must contain positive integers <= 200000");
                    return;
                }
            }
        }
        const auto pts = graph_run_benchmarks(scales);
        json arr = json::array();
        for (const auto& p : pts) {
            arr.push_back({
                {"scale_v", p.scale_v},
                {"scale_e", p.scale_e},
                {"adj_list_bytes", p.adj_list_bytes},
                {"adj_matrix_bytes", p.adj_matrix_bytes},
                {"forward_scan_us", p.forward_scan_us},
                {"reverse_bfs_us", p.reverse_bfs_us}
            });
        }
        send_json_ok(res, arr);
    });

    // Static frontend hosting
    if (!frontend_dir_.empty() && std::filesystem::exists(frontend_dir_)) {
        svr_->set_mount_point("/", frontend_dir_);
    }
}

int ApiServer::bind_to_any_port(const std::string& host) {
    return svr_->bind_to_any_port(host);
}

bool ApiServer::listen_after_bind() {
    return svr_->listen_after_bind();
}

bool ApiServer::listen(const std::string& host, int port) {
    return svr_->listen(host, port);
}

void ApiServer::stop() {
    if (svr_) {
        svr_->stop();
    }
}
