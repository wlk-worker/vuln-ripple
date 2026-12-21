#include "api_server.h"
#include "db_manager.h"

#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

#include "json.hpp"

namespace {

namespace fs = std::filesystem;

bool file_exists(const fs::path& p) {
    std::error_code ec;
    return fs::exists(p, ec) && fs::is_regular_file(p, ec);
}

fs::path find_repo_root(const char* argv0) {
    std::vector<fs::path> bases;
    std::error_code ec;
    bases.push_back(fs::current_path(ec));
    if (argv0 && argv0[0] != '\0') {
        const fs::path exe_dir = fs::path(argv0).parent_path();
        if (!exe_dir.empty()) {
            bases.push_back(exe_dir);
            if (exe_dir.has_parent_path()) bases.push_back(exe_dir.parent_path());
            if (exe_dir.parent_path().has_parent_path()) bases.push_back(exe_dir.parent_path().parent_path());
        }
    }
    for (const auto& base : bases) {
        if (file_exists(base / "config.local.json") || file_exists(base / "config.json")) {
            return base;
        }
    }
    return fs::current_path(ec);
}

fs::path resolve_path(const fs::path& root, const std::string& rel_or_abs) {
    const fs::path p(rel_or_abs);
    if (p.is_absolute()) return p;
    return root / p;
}

} // namespace

int main(int argc, char** argv) {
    const fs::path root = find_repo_root(argc > 0 ? argv[0] : nullptr);
    fs::path cfg_path = root / "config.local.json";
    if (!file_exists(cfg_path)) {
        cfg_path = root / "config.json";
    }
    if (!file_exists(cfg_path)) {
        std::cerr << "[ERROR] Config file not found (checked config.local.json and config.json under "
                  << root.string() << ")" << std::endl;
        return 1;
    }

    std::ifstream ifs(cfg_path, std::ios::binary);
    if (!ifs.is_open()) {
        std::cerr << "[ERROR] Unable to open config file: " << cfg_path.string() << std::endl;
        return 1;
    }

    nlohmann::json cfg_json;
    try {
        cfg_json = nlohmann::json::parse(ifs);
    } catch (const std::exception& e) {
        std::cerr << "[ERROR] Invalid JSON in " << cfg_path.string() << ": " << e.what() << std::endl;
        return 1;
    }

    const auto& m = cfg_json.value("mysql", nlohmann::json::object());
    DbConfig db_cfg;
    db_cfg.host = m.value("host", "127.0.0.1");
    db_cfg.port = m.value("port", 3306);
    db_cfg.user = m.value("user", "root");
    db_cfg.password = m.value("password", "");
    db_cfg.database = m.value("database", "ssc_vuln_platform");

    const auto& s = cfg_json.value("server", nlohmann::json::object());
    const std::string host = s.value("host", "127.0.0.1");
    const int port = s.value("port", 8080);
    const fs::path frontend_dir = resolve_path(root, s.value("frontend_dir", "frontend"));
    const fs::path data_dir = resolve_path(root, s.value("data_dir", "data"));
    const fs::path schema_file = resolve_path(root, s.value("schema_file", "sql/schema.sql"));

    std::cout << "[VulnRipple] Config: " << cfg_path.filename().string()
              << " | MySQL: " << db_cfg.host << ":" << db_cfg.port
              << "/" << db_cfg.database << " (user=" << db_cfg.user << ")" << std::endl;

    DbManager db(db_cfg);
    std::string err;
    if (!db.init_schema_and_seed(schema_file.string(), data_dir.string(), &err)) {
        std::cerr << "[ERROR] Database initialization failed: " << err << std::endl;
        return 1;
    }

    ApiServer server(db, frontend_dir.string());
    if (!server.reload_all_graphs(&err)) {
        std::cerr << "[ERROR] Failed to load dependency graphs: " << err << std::endl;
        return 1;
    }
    server.setup_routes();

    std::cout << "[VulnRipple] Frontend dir: " << frontend_dir.string() << std::endl;
    std::cout << "[VulnRipple] Listening at http://" << host << ":" << port << std::endl;
    std::cout << "[VulnRipple] Press Ctrl+C to stop." << std::endl;

    if (!server.listen(host, port)) {
        std::cerr << "[ERROR] Failed to bind/listen on " << host << ":" << port << std::endl;
        return 1;
    }
    return 0;
}
