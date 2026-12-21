#pragma once

#include <string>
#include <vector>

struct OsvQueryItem {
    int component_db_id;
    std::string name;
    std::string version;
    std::string ecosystem;
};

struct OsvMatchedVuln {
    int component_db_id;
    std::string cve_id;
    double cvss_score;
    std::string severity;      // "LOW" | "MEDIUM" | "HIGH" | "CRITICAL"
    std::string fixed_version;
    std::string description;
};

std::string normalize_osv_ecosystem(const std::string& eco);
std::string build_osv_querybatch_json(const std::vector<OsvQueryItem>& batch);
OsvMatchedVuln parse_osv_vuln_detail_json(const std::string& detail_json, int component_db_id, const std::string& pkg_name);
bool sync_vulnerabilities_from_osv(const std::vector<OsvQueryItem>& items, std::vector<OsvMatchedVuln>* out_vulns, std::string* err_msg);
