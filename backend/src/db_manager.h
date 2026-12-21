#pragma once

#include "graph_engine.h"
#include "osv_client.h"
#include "sbom_parser.h"

#include <mutex>
#include <string>
#include <vector>

#include "json.hpp"

struct DbConfig {
    std::string host;
    int port = 3306;
    std::string user;
    std::string password;
    std::string database;
};

struct ProjectRecord {
    int id = 0;
    std::string project_key;
    std::string name;
    std::string source_type;
    std::string description;
    std::string created_at;
    int comp_count = 0;
    int edge_count = 0;
    int vuln_count = 0;
};

struct ScanRecordRow {
    int id = 0;
    std::string project_key;
    std::string query_type;
    std::string query_target;
    bool prune_dev = true;
    int direct_cnt = 0;
    int trans_cnt = 0;
    int pruned_cnt = 0;
    int max_depth = 0;
    double vpss_score = 0.0;
    int operator_id = 0;
    std::string operator_name;
    std::string scan_time;
};

class DbManager {
public:
    explicit DbManager(const DbConfig& cfg);
    ~DbManager();

    DbManager(const DbManager&) = delete;
    DbManager& operator=(const DbManager&) = delete;

    bool init_schema_and_seed(const std::string& schema_sql_path, const std::string& data_dir, std::string* err);
    bool authenticate_user(const std::string& username, const std::string& password, int* out_uid, std::string* out_role);

    std::vector<ProjectRecord> list_projects();
    bool get_project_by_key(const std::string& key, ProjectRecord* out);
    bool import_project_sbom(const std::string& project_key, const std::string& name, const std::string& desc,
                             const ParsedSBOM& sbom, bool overwrite, int* out_proj_id, std::string* err);
    bool delete_project(const std::string& project_key, std::string* err);

    bool load_project_graph(const std::string& project_key, DependencyGraph** out_graph, std::string* err);
    std::vector<OsvQueryItem> get_project_osv_items(const std::string& project_key);
    int upsert_osv_vulnerabilities(const std::string& project_key, const std::vector<OsvMatchedVuln>& vulns, std::string* err);

    nlohmann::json list_components(const std::string& project_key, const std::string& q, int page, int size, const DependencyGraph* g);
    bool add_component(const std::string& project_key, const std::string& name, const std::string& version,
                       const std::string& eco, int* out_id, std::string* err);
    bool delete_component(int comp_id, std::string* err);

    nlohmann::json list_dependencies(const std::string& project_key, const std::string& q, int page, int size);
    bool add_dependency(const std::string& project_key, int src_id, int dst_id, const std::string& dep_scope,
                        int* out_id, std::string* err);
    bool delete_dependency(int edge_id, std::string* err);

    nlohmann::json list_vulnerabilities(const std::string& project_key, const std::string& q);
    bool add_vulnerability(const std::string& project_key, int comp_id, const std::string& cve_id, double cvss,
                           const std::string& sev, const std::string& fixed_ver, const std::string& desc,
                           int* out_id, std::string* err);
    bool delete_vulnerability(int vuln_id, std::string* err);

    int insert_scan_record(const std::string& project_key, const std::string& qtype, const std::string& qtarget,
                           bool prune_dev, const PropagationReport& rep, int operator_id);
    std::vector<ScanRecordRow> list_scan_records(const std::string& project_key, int operator_id, const std::string& role);
    bool get_scan_record_by_id(int scan_id, ScanRecordRow* out_row);

private:
    bool ensure_connected_locked(bool select_db, std::string* err);
    int get_project_id_locked(const std::string& project_key);
    bool import_project_sbom_locked(const std::string& project_key, const std::string& name, const std::string& desc,
                                    const ParsedSBOM& sbom, bool overwrite, int* out_proj_id, std::string* err);
    bool seed_csv_project_locked(const std::string& dir_path, const std::string& project_key,
                                 const std::string& name, const std::string& desc, std::string* err);

    DbConfig cfg_;
    mutable std::mutex mu_;
    void* conn_ = nullptr; // Opaque MYSQL* handle to avoid leaking mysql.h / winsock headers
};
