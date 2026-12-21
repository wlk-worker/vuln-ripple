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
#include <vector>

#include <mysql.h>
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
    }

    // Clean up temporary test database
    exec_raw_admin_sql(cfg, "DROP DATABASE IF EXISTS `ssc_vuln_platform_test`");

    std::cout << "ALL DB TESTS PASSED" << std::endl;
    return 0;
}
