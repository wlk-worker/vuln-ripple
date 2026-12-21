#pragma once

#include <string>
#include <vector>

struct ParsedComponent {
    std::string temp_id;
    std::string name;
    std::string version;
    std::string ecosystem;
};

struct ParsedDependency {
    int src_idx;
    int dst_idx;
    bool is_runtime; // src_idx depends on dst_idx
};

struct ParsedVulnerability {
    int comp_idx;
    std::string cve_id;
    double cvss_score;
    std::string severity;
    std::string fixed_version;
    std::string description;
};

struct ParsedSBOM {
    std::string detected_source_type; // "NPM_LOCK" | "CARGO_LOCK" | "CYCLONEDX" | "CSV"
    std::vector<ParsedComponent> components;
    std::vector<ParsedDependency> dependencies;
    std::vector<ParsedVulnerability> vulnerabilities;
};

bool parse_package_lock_json(const std::string& json_content,
                             const std::string& fallback_proj_name,
                             ParsedSBOM* out,
                             std::string* err);

bool parse_cargo_lock(const std::string& toml_content,
                      ParsedSBOM* out,
                      std::string* err);

bool parse_cyclonedx_json(const std::string& json_content,
                          ParsedSBOM* out,
                          std::string* err);

bool parse_csv_bundle(const std::string& nodes_csv,
                      const std::string& edges_csv,
                      const std::string& vulns_csv,
                      ParsedSBOM* out,
                      std::string* err);

bool parse_auto_sbom_file(const std::string& filename,
                          const std::string& content,
                          ParsedSBOM* out,
                          std::string* err);
