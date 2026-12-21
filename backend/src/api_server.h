#pragma once

#include "auth_util.h"
#include "db_manager.h"
#include "graph_engine.h"

#include <map>
#include <memory>
#include <mutex>
#include <string>

namespace httplib {
class Server;
}

class ApiServer {
public:
    ApiServer(DbManager& db, const std::string& frontend_dir);
    ~ApiServer();

    ApiServer(const ApiServer&) = delete;
    ApiServer& operator=(const ApiServer&) = delete;

    bool reload_all_graphs(std::string* err);
    bool reload_project_graph(const std::string& project_key, std::string* err);
    void setup_routes();

    int bind_to_any_port(const std::string& host = "127.0.0.1");
    bool listen_after_bind();
    bool listen(const std::string& host, int port);
    void stop();

private:
    struct CachedScan {
        std::string project_key;
        int operator_id = 0;
        PropagationReport report;
    };

    DependencyGraph* get_graph_locked(const std::string& project_key) const;
    bool ensure_scan_cached_locked(int scan_id, std::string* out_project_key,
                                   int* out_operator_id, PropagationReport* out_report,
                                   std::string* err);

    DbManager& db_;
    std::string frontend_dir_;
    SessionManager sessions_;
    std::unique_ptr<httplib::Server> svr_;

    mutable std::mutex mu_;
    std::map<std::string, DependencyGraph*> graphs_;
    std::map<int, CachedScan> scan_cache_;
    std::map<std::string, int> latest_scan_by_project_;
    std::map<std::string, int> latest_scan_by_project_user_;
};
