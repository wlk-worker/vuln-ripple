#include "api_server.h"
#include "auth_util.h"
#include "db_manager.h"
#include "graph_engine.h"
#include "osv_client.h"
#include "sbom_parser.h"

#include <chrono>
#include <cmath>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include <mysql.h>
#include "httplib.h"
#include "json.hpp"

// Always evaluates expr even in Release (NDEBUG) builds.
#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            std::cerr << "[FAIL] " << __FILE__ << ":" << __LINE__ << ": " #cond \
                      << std::endl;                                              \
            std::exit(1);                                                        \
        }                                                                        \
    } while (0)

static bool file_exists(const std::string& path) {
    std::ifstream ifs(path);
    return ifs.good();
}

static std::string find_repo_root() {
    const std::vector<std::string> candidates = {
        ".",
        "..",
        "../..",
        "../../..",
        "D:/VulnRipple"
    };
    for (const auto& c : candidates) {
        if (file_exists(c + "/sql/schema.sql") && file_exists(c + "/config.json")) {
            return c;
        }
    }
    return "D:/VulnRipple";
}

static DbConfig load_test_db_config(const std::string& root) {
    std::string cfg_path = root + "/config.local.json";
    if (!file_exists(cfg_path)) {
        cfg_path = root + "/config.json";
    }
    std::ifstream ifs(cfg_path, std::ios::binary);
    if (!ifs.is_open()) {
        std::cerr << "[FAIL] Unable to open config file: " << cfg_path << std::endl;
        std::exit(1);
    }
    nlohmann::json j = nlohmann::json::parse(ifs);
    const auto& m = j.at("mysql");

    DbConfig cfg;
    cfg.host = m.value("host", "127.0.0.1");
    cfg.port = m.value("port", 3306);
    cfg.user = m.value("user", "root");
    cfg.password = m.value("password", "");
    cfg.database = "ssc_vuln_platform_test";
    return cfg;
}

static void exec_raw_admin_sql(const DbConfig& cfg, const std::string& sql) {
    MYSQL* conn = mysql_init(nullptr);
    if (!conn) {
        std::cerr << "[FAIL] mysql_init failed" << std::endl;
        std::exit(1);
    }
    mysql_options(conn, MYSQL_SET_CHARSET_NAME, "utf8mb4");
    unsigned int timeout = 10;
    mysql_options(conn, MYSQL_OPT_CONNECT_TIMEOUT, &timeout);
    if (!mysql_real_connect(conn, cfg.host.c_str(), cfg.user.c_str(), cfg.password.c_str(),
                            nullptr, static_cast<unsigned int>(cfg.port), nullptr, 0)) {
        std::cerr << "[FAIL] Could not connect to MySQL at " << cfg.host << ":" << cfg.port
                  << " (user=" << cfg.user << "): " << mysql_error(conn) << std::endl;
        std::cerr << "Hint: verify MySQL service is running and config.local.json credentials are correct."
                  << std::endl;
        mysql_close(conn);
        std::exit(1);
    }
    if (mysql_query(conn, sql.c_str()) != 0) {
        std::cerr << "[WARN] Admin SQL failed: " << mysql_error(conn) << std::endl;
    }
    mysql_close(conn);
}

static void test_schema_init_and_seed(DbManager& db, const std::string& root) {
    std::string err;
    const bool ok = db.init_schema_and_seed(root + "/sql/schema.sql", root + "/data", &err);
    if (!ok) {
        std::cerr << "[FAIL] init_schema_and_seed failed: " << err << std::endl;
    }
    CHECK(ok);

    // Default RBAC users
    int uid = 0;
    std::string role;
    CHECK(db.authenticate_user("admin", "admin123", &uid, &role));
    CHECK(uid > 0);
    CHECK(role == "ADMIN");

    CHECK(db.authenticate_user("analyst", "123456", &uid, &role));
    CHECK(uid > 0);
    CHECK(role == "ANALYST");

    CHECK(!db.authenticate_user("admin", "wrongpassword", &uid, &role));
    CHECK(!db.authenticate_user("nonexistent", "123456", &uid, &role));

    // Seeded projects: demo & real
    const auto projects = db.list_projects();
    CHECK(projects.size() >= 2);

    ProjectRecord demo_proj{};
    CHECK(db.get_project_by_key("demo", &demo_proj));
    CHECK(demo_proj.comp_count == 42);
    CHECK(demo_proj.edge_count == 68);
    CHECK(demo_proj.vuln_count == 5);

    ProjectRecord real_proj{};
    CHECK(db.get_project_by_key("real", &real_proj));
    CHECK(real_proj.comp_count > 100);
    CHECK(real_proj.edge_count > 100);
    CHECK(real_proj.vuln_count >= 1);

    // Load memory graph and verify vertex/edge counts match DB & CSV
    DependencyGraph* g = nullptr;
    CHECK(db.load_project_graph("demo", &g, &err));
    CHECK(g != nullptr);
    CHECK(g->num_vertices == demo_proj.comp_count);
    CHECK(g->num_edges == demo_proj.edge_count);

    // Verify propagation analysis runs cleanly on loaded graph
    PropagationReport rep;
    CHECK(graph_analyze_propagation(g, "cve", "CVE-2021-44228", true, 5, &rep, &err));
    CHECK(rep.direct_cnt > 0);

    // Check list_components JSON shape with graph degrees
    auto comps = db.list_components("demo", "log4j-core", 1, 20, g);
    CHECK(comps.contains("total") && comps.contains("page") && comps.contains("size") && comps.contains("items"));
    CHECK(comps["total"].get<int>() == 1);
    CHECK(comps["items"].size() == 1);
    const auto& log4j = comps["items"][0];
    CHECK(log4j["name"].get<std::string>() == "log4j-core");
    CHECK(log4j["version"].get<std::string>() == "2.14.1");
    CHECK(log4j["in_degree"].get<int>() > 0);
    CHECK(log4j["vulns"].is_array() && log4j["vulns"].size() == 1);
    CHECK(log4j["vulns"][0]["cve_id"].get<std::string>() == "CVE-2021-44228");

    graph_destroy(g);

    // Re-running init_schema_and_seed must be idempotent
    CHECK(db.init_schema_and_seed(root + "/sql/schema.sql", root + "/data", &err));
    CHECK(db.list_projects().size() == projects.size());

    std::cout << "[PASS] test_schema_init_and_seed (demo: " << demo_proj.comp_count
              << "V/" << demo_proj.edge_count << "E/" << demo_proj.vuln_count
              << "vulns, real: " << real_proj.comp_count << "V/" << real_proj.edge_count
              << "E/" << real_proj.vuln_count << "vulns)" << std::endl;
}

static void test_db_utf8_and_quote_escaping(DbManager& db) {
    ParsedSBOM sbom;
    sbom.detected_source_type = "CSV";

    const std::string proj_name = u8"支付核心网关'v2";
    const std::string proj_desc = u8"含中文与单引号'和反斜杠\\的测试项目";
    const std::string comp_a_name = u8"订单中心'API";
    const std::string comp_b_name = u8"日志框架\"核心";
    const std::string vuln_desc = u8"Apache Log4j2 'JNDI' 远程代码执行漏洞（高危）";

    sbom.components.push_back({"1", comp_a_name, "1.0.0", "Maven"});
    sbom.components.push_back({"2", comp_b_name, "2.14.1", "Maven"});
    sbom.dependencies.push_back({0, 1, true});
    sbom.vulnerabilities.push_back({1, "CVE-2099-0001", 9.8, "CRITICAL", "2.17.1", vuln_desc});

    int proj_id = 0;
    std::string err;
    CHECK(db.import_project_sbom("utf8_test", proj_name, proj_desc, sbom, true, &proj_id, &err));
    CHECK(proj_id > 0);

    ProjectRecord rec{};
    CHECK(db.get_project_by_key("utf8_test", &rec));
    CHECK(rec.name == proj_name);
    CHECK(rec.description == proj_desc);
    CHECK(rec.comp_count == 2);
    CHECK(rec.edge_count == 1);
    CHECK(rec.vuln_count == 1);

    auto comps = db.list_components("utf8_test", "", 1, 10, nullptr);
    CHECK(comps["total"].get<int>() == 2);
    CHECK(comps["items"][0]["name"].get<std::string>() == comp_a_name);
    CHECK(comps["items"][1]["name"].get<std::string>() == comp_b_name);

    auto deps = db.list_dependencies("utf8_test", "", 1, 10);
    CHECK(deps["total"].get<int>() == 1);
    CHECK(deps["items"][0]["src_label"].get<std::string>() == comp_a_name + "@1.0.0");
    CHECK(deps["items"][0]["dst_label"].get<std::string>() == comp_b_name + "@2.14.1");
    CHECK(deps["items"][0]["dep_scope"].get<std::string>() == "RUNTIME");

    auto vulns = db.list_vulnerabilities("utf8_test", "JNDI");
    CHECK(vulns.is_array() && vulns.size() == 1);
    CHECK(vulns[0]["description"].get<std::string>() == vuln_desc);
    CHECK(vulns[0]["component_label"].get<std::string>() == comp_b_name + "@2.14.1");

    // Clean up utf8_test project
    CHECK(db.delete_project("utf8_test", &err));
    CHECK(!db.get_project_by_key("utf8_test", &rec));

    std::cout << "[PASS] test_db_utf8_and_quote_escaping" << std::endl;
}

static void test_crud_osv_and_scans(DbManager& db) {
    std::string err;

    // Built-in demo project deletion must be rejected
    CHECK(!db.delete_project("demo", &err));
    CHECK(!err.empty());

    // Create a scratch project via manual SBOM import
    ParsedSBOM empty_sbom;
    empty_sbom.detected_source_type = "MANUAL";
    int pid = 0;
    CHECK(db.import_project_sbom("crud_test", "CRUD Test", "desc", empty_sbom, true, &pid, &err));
    CHECK(pid > 0);

    // Components CRUD
    int c1 = 0, c2 = 0;
    CHECK(db.add_component("crud_test", "svc-a", "1.0.0", "npm", &c1, &err));
    CHECK(db.add_component("crud_test", "lib-b", "2.0.0", "npm", &c2, &err));
    CHECK(c1 > 0 && c2 > 0);

    // Dependencies CRUD
    int e1 = 0;
    CHECK(db.add_dependency("crud_test", c1, c2, "RUNTIME", &e1, &err));
    CHECK(e1 > 0);

    auto deps = db.list_dependencies("crud_test", "svc-a", 1, 10);
    CHECK(deps["total"].get<int>() == 1);
    CHECK(deps["items"][0]["id"].get<int>() == e1);

    // Vulnerabilities CRUD
    int v1 = 0;
    CHECK(db.add_vulnerability("crud_test", c2, "CVE-2024-1111", 7.5, "HIGH", "2.0.1", "test vuln", &v1, &err));
    CHECK(v1 > 0);
    CHECK(db.list_vulnerabilities("crud_test", "CVE-2024-1111").size() == 1);

    // Cross-project component ownership validation must reject foreign component IDs
    {
        auto demo_comps = db.list_components("demo", "", 1, 1, nullptr);
        CHECK(demo_comps["items"].size() == 1);
        const int demo_comp_id = demo_comps["items"][0]["id"].get<int>();
        int bad_edge = 0, bad_vuln = 0;
        std::string xerr;
        CHECK(!db.add_dependency("crud_test", c1, demo_comp_id, "RUNTIME", &bad_edge, &xerr));
        CHECK(!xerr.empty());
        xerr.clear();
        CHECK(!db.add_vulnerability("crud_test", demo_comp_id, "CVE-2024-9998", 7.0, "HIGH", "", "cross-project", &bad_vuln, &xerr));
        CHECK(!xerr.empty());
    }

    // OSV query items & idempotent upsert
    auto osv_items = db.get_project_osv_items("crud_test");
    CHECK(osv_items.size() == 2);

    std::vector<OsvMatchedVuln> matched = {
        {c2, "GHSA-test-0001", 8.8, "HIGH", "2.1.0", "OSV matched flaw v1"}
    };
    int cnt1 = db.upsert_osv_vulnerabilities("crud_test", matched, &err);
    CHECK(cnt1 >= 1);
    CHECK(db.list_vulnerabilities("crud_test", "GHSA-test-0001").size() == 1);

    // Second upsert with updated description must NOT duplicate
    matched[0].description = "OSV matched flaw v2";
    int cnt2 = db.upsert_osv_vulnerabilities("crud_test", matched, &err);
    CHECK(cnt2 >= 0);
    auto ghsa_list = db.list_vulnerabilities("crud_test", "GHSA-test-0001");
    CHECK(ghsa_list.size() == 1);
    CHECK(ghsa_list[0]["description"].get<std::string>() == "OSV matched flaw v2");

    // Scan records
    int admin_uid = 0, analyst_uid = 0;
    std::string role;
    CHECK(db.authenticate_user("admin", "admin123", &admin_uid, &role));
    CHECK(db.authenticate_user("analyst", "123456", &analyst_uid, &role));

    PropagationReport rep{};
    rep.target_label = "CVE-2024-1111";
    rep.direct_cnt = 1;
    rep.trans_cnt = 0;
    rep.pruned_cnt = 0;
    rep.max_depth = 1;
    rep.vpss_score = 7.50;

    int s1 = db.insert_scan_record("crud_test", "cve", "CVE-2024-1111", true, rep, admin_uid);
    int s2 = db.insert_scan_record("crud_test", "component", "lib-b@2.0.0", false, rep, analyst_uid);
    CHECK(s1 > 0 && s2 > 0);

    ScanRecordRow row{};
    CHECK(db.get_scan_record_by_id(s1, &row));
    CHECK(row.project_key == "crud_test");
    CHECK(row.query_type == "cve");
    CHECK(row.query_target == "CVE-2024-1111");
    CHECK(row.prune_dev == true);
    CHECK(row.operator_name == "admin");

    auto admin_scans = db.list_scan_records("crud_test", admin_uid, "ADMIN");
    CHECK(admin_scans.size() == 2);
    auto analyst_scans = db.list_scan_records("crud_test", analyst_uid, "ANALYST");
    CHECK(analyst_scans.size() == 1);
    CHECK(analyst_scans[0].id == s2);

    // Delete individual entities
    CHECK(db.delete_vulnerability(v1, &err));
    CHECK(db.delete_dependency(e1, &err));
    CHECK(db.delete_component(c1, &err));
    CHECK(db.delete_project("crud_test", &err));

    std::cout << "[PASS] test_crud_osv_and_scans" << std::endl;
}

static void test_batch_import_performance(DbManager& db) {
    ParsedSBOM sbom;
    sbom.detected_source_type = "CSV";
    constexpr int N = 500;
    for (int i = 0; i < N; ++i) {
        sbom.components.push_back({std::to_string(i), "pkg-" + std::to_string(i), "1.0.0", "npm"});
    }
    for (int i = 1; i < N; ++i) {
        sbom.dependencies.push_back({i, i - 1, (i % 4 != 0)});
        if (i >= 2) {
            sbom.dependencies.push_back({i, i - 2, true});
        }
    }
    sbom.vulnerabilities.push_back({0, "CVE-2099-9999", 9.0, "CRITICAL", "2.0.0", "root flaw"});

    std::string err;
    int pid = 0;
    const auto t0 = std::chrono::steady_clock::now();
    CHECK(db.import_project_sbom("perf_test", "Perf Test", "batch test", sbom, true, &pid, &err));
    const auto t1 = std::chrono::steady_clock::now();
    const double ms = std::chrono::duration<double, std::milli>(t1 - t0).count();

    ProjectRecord rec{};
    CHECK(db.get_project_by_key("perf_test", &rec));
    CHECK(rec.comp_count == N);
    CHECK(rec.edge_count == static_cast<int>(sbom.dependencies.size()));
    CHECK(rec.vuln_count == 1);
    CHECK(db.delete_project("perf_test", &err));

    std::cout << "[PASS] test_batch_import_performance (" << ms << " ms for " << N << " nodes, "
              << sbom.dependencies.size() << " edges)" << std::endl;
}

static std::string read_text_file(const std::string& path) {
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs.is_open()) {
        std::cerr << "[FAIL] Unable to open file: " << path << std::endl;
        std::exit(1);
    }
    std::ostringstream oss;
    oss << ifs.rdbuf();
    return oss.str();
}

static void test_http_api_and_rbac(DbManager& db, const std::string& root) {
    ApiServer server(db, root + "/frontend");
    std::string err;
    CHECK(server.reload_all_graphs(&err));
    server.setup_routes();

    const int port = server.bind_to_any_port("127.0.0.1");
    CHECK(port > 0);
    std::thread server_thread([&server]() {
        server.listen_after_bind();
    });

    // Give the server thread a brief moment to enter the accept loop
    std::this_thread::sleep_for(std::chrono::milliseconds(50));

    httplib::Client cli("127.0.0.1", port);
    cli.set_connection_timeout(5, 0);
    cli.set_read_timeout(10, 0);

    // 1. Unauthorized access must return 401
    {
        auto res = cli.Get("/api/projects");
        CHECK(res != nullptr);
        CHECK(res->status == 401);
        auto j = nlohmann::json::parse(res->body);
        CHECK(j["code"].get<int>() == 401);
    }

    // 2. Login as analyst (ANALYST role)
    std::string analyst_token;
    {
        nlohmann::json body = {{"username", "analyst"}, {"password", "123456"}};
        auto res = cli.Post("/api/auth/login", body.dump(), "application/json");
        CHECK(res != nullptr && res->status == 200);
        auto j = nlohmann::json::parse(res->body);
        CHECK(j["code"].get<int>() == 200);
        CHECK(j["data"]["role"].get<std::string>() == "ANALYST");
        analyst_token = j["data"]["token"].get<std::string>();
        CHECK(!analyst_token.empty());
    }
    httplib::Headers analyst_hdr = {{"Authorization", "Bearer " + analyst_token}};

    // analyst GET /api/auth/me
    {
        auto res = cli.Get("/api/auth/me", analyst_hdr);
        CHECK(res != nullptr && res->status == 200);
        auto j = nlohmann::json::parse(res->body);
        CHECK(j["data"]["username"].get<std::string>() == "analyst");
        CHECK(j["data"]["role"].get<std::string>() == "ANALYST");
    }

    // analyst GET /api/graph/global?project=demo
    {
        auto res = cli.Get("/api/graph/global?project=demo", analyst_hdr);
        CHECK(res != nullptr && res->status == 200);
        auto j = nlohmann::json::parse(res->body);
        CHECK(j["code"].get<int>() == 200);
        CHECK(j["data"]["project"].get<std::string>() == "demo");
        CHECK(j["data"]["nodes"].is_array() && !j["data"]["nodes"].empty());
        CHECK(j["data"]["links"].is_array() && !j["data"]["links"].empty());
        // Verify edge orientation contract: source == dep_dst_id, target == dep_src_id
        const auto& l0 = j["data"]["links"][0];
        CHECK(l0["source"].get<int>() == l0["dep_dst_id"].get<int>());
        CHECK(l0["target"].get<int>() == l0["dep_src_id"].get<int>());
        CHECK(l0["is_propagation_edge"].get<bool>() == false);
    }

    // analyst POST /api/analyze/propagate
    int demo_scan_id = 0;
    int analyst_affected_id = 0;
    {
        nlohmann::json body = {
            {"project", "demo"},
            {"query_type", "cve"},
            {"query_value", "CVE-2021-44228"},
            {"prune_dev", true}
        };
        auto res = cli.Post("/api/analyze/propagate", analyst_hdr, body.dump(), "application/json");
        CHECK(res != nullptr && res->status == 200);
        auto j = nlohmann::json::parse(res->body);
        CHECK(j["code"].get<int>() == 200);
        demo_scan_id = j["data"]["scan_id"].get<int>();
        CHECK(demo_scan_id > 0);
        CHECK(j["data"]["nodes"].is_array() && !j["data"]["nodes"].empty());
        for (const auto& nd : j["data"]["nodes"]) {
            if (nd["depth"].get<int>() >= 1) {
                analyst_affected_id = nd["id"].get<int>();
                break;
            }
        }
        CHECK(analyst_affected_id > 0);
        CHECK(j["data"]["remediation_plan"]["topo_levels"].is_array() &&
              !j["data"]["remediation_plan"]["topo_levels"].empty());
        CHECK(j["data"]["top_k_hubs"].is_array() && !j["data"]["top_k_hubs"].empty());
    }

    // Query-token restriction: ?token= rejected on non-export endpoints, allowed on /api/analyze/export
    {
        auto r_proj = cli.Get("/api/projects?token=" + analyst_token);
        CHECK(r_proj != nullptr && r_proj->status == 401);

        auto r_exp = cli.Get("/api/analyze/export?scan_id=" + std::to_string(demo_scan_id) + "&token=" + analyst_token);
        CHECK(r_exp != nullptr && r_exp->status == 200);
    }

    // Omitted scan_id on GET /api/analyze/path resolves analyst's own latest scan for the project
    {
        auto r_path = cli.Get("/api/analyze/path?project=demo&target_id=" + std::to_string(analyst_affected_id), analyst_hdr);
        CHECK(r_path != nullptr && r_path->status == 200);
        auto j = nlohmann::json::parse(r_path->body);
        CHECK(j["code"].get<int>() == 200);
        CHECK(j["data"]["hop_count"].get<int>() >= 1);
    }

    // analyst MUST be blocked (403) on write/delete endpoints
    {
        nlohmann::json comp_body = {
            {"project", "demo"}, {"name", "evil"}, {"version", "1.0.0"}, {"ecosystem", "npm"}
        };
        auto r1 = cli.Post("/api/components", analyst_hdr, comp_body.dump(), "application/json");
        CHECK(r1 != nullptr && r1->status == 403);
        CHECK(nlohmann::json::parse(r1->body)["code"].get<int>() == 403);

        auto r2 = cli.Delete("/api/projects/demo", analyst_hdr);
        CHECK(r2 != nullptr && r2->status == 403);
        CHECK(nlohmann::json::parse(r2->body)["code"].get<int>() == 403);
    }

    // analyst CAN run benchmark (requires login, allowed for ADMIN & ANALYST)
    {
        nlohmann::json body = {{"scales", nlohmann::json::array({200, 400})}};
        auto res = cli.Post("/api/benchmark/run", analyst_hdr, body.dump(), "application/json");
        CHECK(res != nullptr && res->status == 200);
        auto j = nlohmann::json::parse(res->body);
        CHECK(j["code"].get<int>() == 200);
        CHECK(j["data"].is_array() && j["data"].size() == 2);
        CHECK(j["data"][0]["scale_v"].get<int>() == 200);
    }

    // 3. Login as admin (ADMIN role)
    std::string admin_token;
    {
        nlohmann::json body = {{"username", "admin"}, {"password", "admin123"}};
        auto res = cli.Post("/api/auth/login", body.dump(), "application/json");
        CHECK(res != nullptr && res->status == 200);
        auto j = nlohmann::json::parse(res->body);
        CHECK(j["code"].get<int>() == 200);
        CHECK(j["data"]["role"].get<std::string>() == "ADMIN");
        admin_token = j["data"]["token"].get<std::string>();
        CHECK(!admin_token.empty());
    }
    httplib::Headers admin_hdr = {{"Authorization", "Bearer " + admin_token}};

    // admin cannot delete built-in demo (400)
    {
        auto res = cli.Delete("/api/projects/demo", admin_hdr);
        CHECK(res != nullptr && res->status == 400);
        CHECK(nlohmann::json::parse(res->body)["code"].get<int>() == 400);
    }

    // admin multipart import sample-package-lock.json -> npm_test
    const std::string sample_lock = read_text_file(root + "/data/samples/sample-package-lock.json");
    {
        httplib::MultipartFormDataItems items = {
            {"project_key", "npm_test", "", "text/plain"},
            {"name", "NPM Test Project", "", "text/plain"},
            {"description", "Imported via multipart test", "", "text/plain"},
            {"overwrite", "true", "", "text/plain"},
            {"file", sample_lock, "package-lock.json", "application/json"}
        };
        auto res = cli.Post("/api/projects/import", admin_hdr, items);
        CHECK(res != nullptr && res->status == 200);
        auto j = nlohmann::json::parse(res->body);
        CHECK(j["code"].get<int>() == 200);
        CHECK(j["data"]["project_key"].get<std::string>() == "npm_test");
        CHECK(j["data"]["source_type"].get<std::string>() == "NPM_LOCK");
        CHECK(j["data"]["comp_count"].get<int>() > 0);
    }

    // Verify npm_test appears in GET /api/projects
    {
        auto res = cli.Get("/api/projects", admin_hdr);
        CHECK(res != nullptr && res->status == 200);
        auto j = nlohmann::json::parse(res->body);
        bool found = false;
        for (const auto& p : j["data"]) {
            if (p["project_key"].get<std::string>() == "npm_test") {
                found = true;
                break;
            }
        }
        CHECK(found);
    }

    // Manual add component + dependency + vulnerability on npm_test
    int app_id = 0, lib_id = 0, edge_id = 0, vuln_id = 0;
    {
        nlohmann::json c1 = {{"project", "npm_test"}, {"name", "edge-svc"}, {"version", "1.0.0"}, {"ecosystem", "npm"}};
        auto r1 = cli.Post("/api/components", admin_hdr, c1.dump(), "application/json");
        CHECK(r1 != nullptr && r1->status == 200);
        app_id = nlohmann::json::parse(r1->body)["data"]["id"].get<int>();

        nlohmann::json c2 = {{"project", "npm_test"}, {"name", "vuln-leaf"}, {"version", "0.9.0"}, {"ecosystem", "npm"}};
        auto r2 = cli.Post("/api/components", admin_hdr, c2.dump(), "application/json");
        CHECK(r2 != nullptr && r2->status == 200);
        lib_id = nlohmann::json::parse(r2->body)["data"]["id"].get<int>();
        CHECK(app_id > 0 && lib_id > 0);

        nlohmann::json dep = {{"project", "npm_test"}, {"src_id", app_id}, {"dst_id", lib_id}, {"dep_scope", "RUNTIME"}};
        auto r3 = cli.Post("/api/dependencies", admin_hdr, dep.dump(), "application/json");
        CHECK(r3 != nullptr && r3->status == 200);
        edge_id = nlohmann::json::parse(r3->body)["data"]["id"].get<int>();
        CHECK(edge_id > 0);

        nlohmann::json vuln = {
            {"project", "npm_test"},
            {"component_id", lib_id},
            {"cve_id", "CVE-2026-9999"},
            {"cvss_score", 9.8},
            {"severity", "CRITICAL"},
            {"fixed_version", "1.0.0"},
            {"description", "Synthetic test flaw"}
        };
        auto r4 = cli.Post("/api/vulnerabilities", admin_hdr, vuln.dump(), "application/json");
        CHECK(r4 != nullptr && r4->status == 200);
        vuln_id = nlohmann::json::parse(r4->body)["data"]["id"].get<int>();
        CHECK(vuln_id > 0);
    }

    // Propagation trace on npm_test
    int npm_scan_id = 0;
    {
        nlohmann::json body = {
            {"project", "npm_test"},
            {"query_type", "cve"},
            {"query_value", "CVE-2026-9999"},
            {"prune_dev", true}
        };
        auto res = cli.Post("/api/analyze/propagate", admin_hdr, body.dump(), "application/json");
        CHECK(res != nullptr && res->status == 200);
        auto j = nlohmann::json::parse(res->body);
        CHECK(j["code"].get<int>() == 200);
        npm_scan_id = j["data"]["scan_id"].get<int>();
        CHECK(npm_scan_id > 0);
        CHECK(j["data"]["summary"]["direct_cnt"].get<int>() >= 1);
    }

    // Shortest path query (with and without explicit scan_id)
    {
        std::string url = "/api/analyze/path?project=npm_test&target_id=" + std::to_string(app_id) +
                          "&scan_id=" + std::to_string(npm_scan_id);
        auto res = cli.Get(url, admin_hdr);
        CHECK(res != nullptr && res->status == 200);
        auto j = nlohmann::json::parse(res->body);
        CHECK(j["code"].get<int>() == 200);
        CHECK(j["data"]["hop_count"].get<int>() == 1);
        CHECK(j["data"]["path_node_ids"].size() == 2);
        CHECK(j["data"]["path_node_ids"][0].get<int>() == lib_id);
        CHECK(j["data"]["path_node_ids"][1].get<int>() == app_id);
        CHECK(j["data"]["path_edge_ids"].size() == 1);
        CHECK(j["data"]["path_edge_ids"][0].get<int>() == edge_id);
    }

    // Cross-user scan authorization (IDOR): analyst cannot read/export admin's scan_id (403)
    {
        auto r_exp_idor = cli.Get("/api/analyze/export?scan_id=" + std::to_string(npm_scan_id), analyst_hdr);
        CHECK(r_exp_idor != nullptr && r_exp_idor->status == 403);
        CHECK(nlohmann::json::parse(r_exp_idor->body)["code"].get<int>() == 403);

        std::string path_url = "/api/analyze/path?project=npm_test&target_id=" + std::to_string(app_id) +
                               "&scan_id=" + std::to_string(npm_scan_id);
        auto r_path_idor = cli.Get(path_url, analyst_hdr);
        CHECK(r_path_idor != nullptr && r_path_idor->status == 403);
        CHECK(nlohmann::json::parse(r_path_idor->body)["code"].get<int>() == 403);
    }

    // UTF-8 BOM CSV export via ?token= query param
    {
        std::string url = "/api/analyze/export?scan_id=" + std::to_string(npm_scan_id) + "&token=" + admin_token;
        auto res = cli.Get(url);
        CHECK(res != nullptr && res->status == 200);
        const std::string& csv = res->body;
        CHECK(csv.size() > 3);
        CHECK(static_cast<unsigned char>(csv[0]) == 0xEF &&
              static_cast<unsigned char>(csv[1]) == 0xBB &&
              static_cast<unsigned char>(csv[2]) == 0xBF);
        CHECK(csv.find("vuln-leaf") != std::string::npos);
        CHECK(csv.find("edge-svc") != std::string::npos);
        CHECK(csv.find("CVE-2026-9999") != std::string::npos);
    }

    // Scan history & JSON import + cleanup
    {
        auto res = cli.Get("/api/scans?project=npm_test", admin_hdr);
        CHECK(res != nullptr && res->status == 200);
        auto j = nlohmann::json::parse(res->body);
        CHECK(j["data"].is_array() && !j["data"].empty());

        nlohmann::json json_imp = {
            {"project_key", "json_test"},
            {"name", "JSON Import Test"},
            {"overwrite", true},
            {"filename", "package-lock.json"},
            {"content", sample_lock}
        };
        auto r_imp = cli.Post("/api/projects/import", admin_hdr, json_imp.dump(), "application/json");
        CHECK(r_imp != nullptr && r_imp->status == 200);
        CHECK(nlohmann::json::parse(r_imp->body)["data"]["project_key"].get<std::string>() == "json_test");
        auto r_del_j = cli.Delete("/api/projects/json_test", admin_hdr);
        CHECK(r_del_j != nullptr && r_del_j->status == 200);

        CHECK(cli.Delete("/api/vulnerabilities/" + std::to_string(vuln_id), admin_hdr)->status == 200);
        CHECK(cli.Delete("/api/dependencies/" + std::to_string(edge_id), admin_hdr)->status == 200);
        CHECK(cli.Delete("/api/components/" + std::to_string(app_id), admin_hdr)->status == 200);

        // Regression test: exporting a historical scan_id after component deletion (graph reload)
        // must invalidate stale graph_idx cache and recompute cleanly without crashing or OOB read.
        {
            // Re-add vuln on vuln-leaf so the historical scan still has a valid source vertex
            nlohmann::json vuln_readd = {
                {"project", "npm_test"},
                {"component_id", lib_id},
                {"cve_id", "CVE-2026-9999"},
                {"cvss_score", 9.8},
                {"severity", "CRITICAL"},
                {"fixed_version", "1.0.0"},
                {"description", "Synthetic test flaw"}
            };
            CHECK(cli.Post("/api/vulnerabilities", admin_hdr, vuln_readd.dump(), "application/json")->status == 200);

            std::string url = "/api/analyze/export?scan_id=" + std::to_string(npm_scan_id) + "&token=" + admin_token;
            auto res_after = cli.Get(url);
            CHECK(res_after != nullptr && res_after->status == 200);
            const std::string& csv_after = res_after->body;
            CHECK(csv_after.size() > 3);
            CHECK(static_cast<unsigned char>(csv_after[0]) == 0xEF &&
                  static_cast<unsigned char>(csv_after[1]) == 0xBB &&
                  static_cast<unsigned char>(csv_after[2]) == 0xBF);
            CHECK(csv_after.find("vuln-leaf") != std::string::npos);
            CHECK(csv_after.find("edge-svc") == std::string::npos);
        }

        CHECK(cli.Delete("/api/projects/npm_test", admin_hdr)->status == 200);
    }

    server.stop();
    if (server_thread.joinable()) {
        server_thread.join();
    }

    std::cout << "[PASS] test_http_api_and_rbac (demo_scan_id=" << demo_scan_id
              << ", npm_scan_id=" << npm_scan_id << ")" << std::endl;
}

int main() {
    const std::string root = find_repo_root();
    const DbConfig cfg = load_test_db_config(root);

    // Ensure a clean test database before running
    exec_raw_admin_sql(cfg, "DROP DATABASE IF EXISTS `ssc_vuln_platform_test`");

    {
        DbManager db(cfg);
        test_schema_init_and_seed(db, root);
        test_db_utf8_and_quote_escaping(db);
        test_crud_osv_and_scans(db);
        test_batch_import_performance(db);
        test_http_api_and_rbac(db, root);
    }

    // Clean up temporary test database
    exec_raw_admin_sql(cfg, "DROP DATABASE IF EXISTS `ssc_vuln_platform_test`");

    std::cout << "ALL DB AND API TESTS PASSED" << std::endl;
    return 0;
}
