#include "sbom_parser.h"

#include "json.hpp"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstdlib>
#include <map>
#include <sstream>
#include <unordered_map>
#include <utility>

using json = nlohmann::json;

namespace {

inline void set_error(std::string* err, const std::string& msg) {
    if (err) {
        *err = msg;
    }
}

inline std::string strip_utf8_bom(const std::string& s) {
    if (s.size() >= 3 &&
        static_cast<unsigned char>(s[0]) == 0xEF &&
        static_cast<unsigned char>(s[1]) == 0xBB &&
        static_cast<unsigned char>(s[2]) == 0xBF) {
        return s.substr(3);
    }
    return s;
}

inline std::string trim(const std::string& s) {
    size_t b = 0;
    while (b < s.size() && std::isspace(static_cast<unsigned char>(s[b]))) {
        ++b;
    }
    size_t e = s.size();
    while (e > b && std::isspace(static_cast<unsigned char>(s[e - 1]))) {
        --e;
    }
    return s.substr(b, e - b);
}

inline std::string to_lower_ascii(std::string s) {
    for (char& c : s) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return s;
}

inline std::string to_upper_ascii(std::string s) {
    for (char& c : s) {
        c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    }
    return s;
}

inline std::string normalize_severity(const std::string& raw, double score) {
    const std::string u = to_upper_ascii(trim(raw));
    if (u == "CRITICAL" || u == "HIGH" || u == "MEDIUM" || u == "LOW") {
        return u;
    }
    if (u == "MODERATE") {
        return "MEDIUM";
    }
    if (score >= 9.0) return "CRITICAL";
    if (score >= 7.0) return "HIGH";
    if (score >= 4.0) return "MEDIUM";
    return "LOW";
}

// Helper that deduplicates components by (name, version) and edges by (src_idx, dst_idx)
// with RUNTIME winning over DEV.
struct SbomBuilder {
    ParsedSBOM sbom;
    std::unordered_map<std::string, int> name_ver_to_idx;
    std::map<std::pair<int, int>, size_t> edge_pos;

    explicit SbomBuilder(const std::string& source_type) {
        sbom.detected_source_type = source_type;
    }

    int add_component(const std::string& temp_id,
                      const std::string& name,
                      const std::string& version,
                      const std::string& ecosystem) {
        if (name.empty()) {
            return -1;
        }
        const std::string ver = version.empty() ? "0.0.0" : version;
        const std::string key = name + "\x1f" + ver;
        const auto it = name_ver_to_idx.find(key);
        if (it != name_ver_to_idx.end()) {
            if (sbom.components[it->second].temp_id.empty() && !temp_id.empty()) {
                sbom.components[it->second].temp_id = temp_id;
            }
            return it->second;
        }
        const int idx = static_cast<int>(sbom.components.size());
        ParsedComponent c;
        c.temp_id = temp_id.empty() ? (name + "@" + ver) : temp_id;
        c.name = name;
        c.version = ver;
        c.ecosystem = ecosystem.empty() ? "Generic" : ecosystem;
        sbom.components.push_back(std::move(c));
        name_ver_to_idx[key] = idx;
        return idx;
    }

    void add_edge(int src_idx, int dst_idx, bool is_runtime) {
        const int n = static_cast<int>(sbom.components.size());
        if (src_idx < 0 || src_idx >= n || dst_idx < 0 || dst_idx >= n || src_idx == dst_idx) {
            return;
        }
        const auto key = std::make_pair(src_idx, dst_idx);
        const auto it = edge_pos.find(key);
        if (it != edge_pos.end()) {
            if (is_runtime) {
                sbom.dependencies[it->second].is_runtime = true;
            }
            return;
        }
        edge_pos[key] = sbom.dependencies.size();
        sbom.dependencies.push_back({src_idx, dst_idx, is_runtime});
    }

    void add_vuln(int comp_idx,
                  const std::string& cve_id,
                  double cvss_score,
                  const std::string& severity,
                  const std::string& fixed_version,
                  const std::string& description) {
        const int n = static_cast<int>(sbom.components.size());
        if (comp_idx < 0 || comp_idx >= n || cve_id.empty()) {
            return;
        }
        ParsedVulnerability v;
        v.comp_idx = comp_idx;
        v.cve_id = cve_id;
        v.cvss_score = cvss_score;
        v.severity = normalize_severity(severity, cvss_score);
        v.fixed_version = fixed_version;
        v.description = description;
        sbom.vulnerabilities.push_back(std::move(v));
    }
};

// Extract the package name from an npm lockfile v2/v3 package path such as:
//   "node_modules/@babel/core" -> "@babel/core"
//   "node_modules/foo/node_modules/semver" -> "semver"
std::string npm_name_from_pkg_path(const std::string& path) {
    const std::string marker = "node_modules/";
    const size_t pos = path.rfind(marker);
    if (pos == std::string::npos) {
        return path;
    }
    return path.substr(pos + marker.size());
}

// Resolve a dependency name from a given npm package path by walking up parent
// node_modules directories (nested first, then hoisted root).
std::string resolve_npm_pkg_path(const std::unordered_map<std::string, int>& path_to_idx,
                                 const std::string& owner_path,
                                 const std::string& dep_name) {
    std::string cur = owner_path;
    while (true) {
        const std::string candidate = cur.empty()
                                          ? ("node_modules/" + dep_name)
                                          : (cur + "/node_modules/" + dep_name);
        if (path_to_idx.find(candidate) != path_to_idx.end()) {
            return candidate;
        }
        if (cur.empty()) {
            break;
        }
        const std::string marker = "node_modules/";
        const size_t last_nm = cur.rfind(marker);
        if (last_nm == std::string::npos) {
            cur.clear();
        } else if (last_nm == 0) {
            cur.clear();
        } else {
            // Strip trailing "/node_modules/..."
            cur = cur.substr(0, last_nm - 1);
        }
    }
    return "";
}

void parse_npm_v1_deps(const json& deps_obj,
                       int parent_idx,
                       bool parent_is_dev,
                       SbomBuilder& builder) {
    if (!deps_obj.is_object()) {
        return;
    }
    for (auto it = deps_obj.begin(); it != deps_obj.end(); ++it) {
        if (!it.value().is_object()) {
            continue;
        }
        const std::string dep_name = it.key();
        const json& entry = it.value();
        const std::string version = entry.value("version", std::string("0.0.0"));
        const bool is_dev = parent_is_dev || entry.value("dev", false);
        const int dep_idx = builder.add_component(dep_name + "@" + version, dep_name, version, "npm");
        if (dep_idx >= 0 && parent_idx >= 0) {
            builder.add_edge(parent_idx, dep_idx, !is_dev);
        }
        if (entry.contains("dependencies") && entry["dependencies"].is_object()) {
            parse_npm_v1_deps(entry["dependencies"], dep_idx, is_dev, builder);
        }
    }
}

std::string ecosystem_from_purl(const std::string& purl) {
    const std::string lower = to_lower_ascii(purl);
    if (lower.rfind("pkg:maven/", 0) == 0) return "Maven";
    if (lower.rfind("pkg:npm/", 0) == 0) return "npm";
    if (lower.rfind("pkg:cargo/", 0) == 0) return "crates.io";
    if (lower.rfind("pkg:pypi/", 0) == 0) return "PyPI";
    if (lower.rfind("pkg:golang/", 0) == 0) return "Go";
    if (lower.rfind("pkg:nuget/", 0) == 0) return "NuGet";
    if (lower.rfind("pkg:deb/", 0) == 0) return "Debian";
    if (lower.rfind("pkg:apt/", 0) == 0) return "APT";
    return "Generic";
}

// Parse RFC-4180 CSV text into rows of fields, handling CRLF, quoted fields, and escaped quotes.
std::vector<std::vector<std::string>> parse_csv_rows(const std::string& raw_input) {
    const std::string input = strip_utf8_bom(raw_input);
    std::vector<std::vector<std::string>> rows;
    std::vector<std::string> row;
    std::string field;
    bool in_quotes = false;
    bool field_started = false;

    const size_t n = input.size();
    for (size_t i = 0; i < n; ++i) {
        const char c = input[i];
        if (in_quotes) {
            if (c == '"') {
                if (i + 1 < n && input[i + 1] == '"') {
                    field.push_back('"');
                    ++i;
                } else {
                    in_quotes = false;
                }
            } else {
                field.push_back(c);
            }
        } else {
            if (c == '"' && field.empty()) {
                in_quotes = true;
                field_started = true;
            } else if (c == ',') {
                row.push_back(field);
                field.clear();
                field_started = true;
            } else if (c == '\r') {
                if (i + 1 < n && input[i + 1] == '\n') {
                    ++i;
                }
                if (field_started || !field.empty() || !row.empty()) {
                    row.push_back(field);
                    rows.push_back(std::move(row));
                    row.clear();
                    field.clear();
                    field_started = false;
                }
            } else if (c == '\n') {
                if (field_started || !field.empty() || !row.empty()) {
                    row.push_back(field);
                    rows.push_back(std::move(row));
                    row.clear();
                    field.clear();
                    field_started = false;
                }
            } else {
                field.push_back(c);
                field_started = true;
            }
        }
    }
    if (field_started || !field.empty() || !row.empty()) {
        row.push_back(field);
        rows.push_back(std::move(row));
    }
    return rows;
}

std::string unquote_toml_string(const std::string& raw) {
    std::string s = trim(raw);
    if (s.size() >= 2 && s.front() == '"' && s.back() == '"') {
        s = s.substr(1, s.size() - 2);
    }
    return s;
}

struct CargoPkg {
    std::string name;
    std::string version;
    std::vector<std::string> deps;
};

} // namespace

bool parse_package_lock_json(const std::string& json_content,
                             const std::string& fallback_proj_name,
                             ParsedSBOM* out,
                             std::string* err) {
    if (!out) {
        set_error(err, "Output ParsedSBOM pointer is null");
        return false;
    }
    json root;
    try {
        root = json::parse(strip_utf8_bom(json_content));
    } catch (const std::exception& ex) {
        set_error(err, std::string("Invalid package-lock.json: ") + ex.what());
        return false;
    }
    if (!root.is_object()) {
        set_error(err, "package-lock.json root must be a JSON object");
        return false;
    }

    SbomBuilder builder("NPM_LOCK");
    const std::string top_name = root.value("name", fallback_proj_name.empty() ? std::string("npm-project") : fallback_proj_name);
    const std::string top_ver = root.value("version", std::string("1.0.0"));

    // npm lockfileVersion 2 & 3: "packages" object
    if (root.contains("packages") && root["packages"].is_object()) {
        const json& pkgs = root["packages"];
        std::unordered_map<std::string, int> path_to_idx;
        std::unordered_map<std::string, bool> path_is_dev;

        // First pass: register all packages and map path -> component index
        for (auto it = pkgs.begin(); it != pkgs.end(); ++it) {
            if (!it.value().is_object()) {
                continue;
            }
            const std::string path = it.key();
            const json& entry = it.value();
            if (entry.value("link", false) && !entry.contains("version")) {
                continue;
            }

            std::string name;
            std::string version;
            if (path.empty()) {
                name = entry.value("name", top_name);
                version = entry.value("version", top_ver);
            } else {
                name = entry.value("name", npm_name_from_pkg_path(path));
                version = entry.value("version", std::string("0.0.0"));
            }
            const int idx = builder.add_component(path.empty() ? (name + "@" + version) : path,
                                                  name, version, "npm");
            if (idx >= 0) {
                path_to_idx[path] = idx;
                path_is_dev[path] = entry.value("dev", false);
            }
        }

        // Second pass: resolve dependencies (nested first, hoisted fallback)
        for (auto it = pkgs.begin(); it != pkgs.end(); ++it) {
            if (!it.value().is_object()) {
                continue;
            }
            const std::string path = it.key();
            const auto src_it = path_to_idx.find(path);
            if (src_it == path_to_idx.end()) {
                continue;
            }
            const int src_idx = src_it->second;
            const bool owner_dev = path_is_dev[path];
            const json& entry = it.value();

            auto link_dep_group = [&](const char* field_name, bool force_dev) {
                if (!entry.contains(field_name) || !entry[field_name].is_object()) {
                    return;
                }
                const json& deps = entry[field_name];
                for (auto dit = deps.begin(); dit != deps.end(); ++dit) {
                    const std::string dep_name = dit.key();
                    const std::string resolved_path = resolve_npm_pkg_path(path_to_idx, path, dep_name);
                    if (resolved_path.empty()) {
                        continue;
                    }
                    const int dst_idx = path_to_idx[resolved_path];
                    const bool target_dev = path_is_dev[resolved_path];
                    const bool is_runtime = !force_dev && !owner_dev && !target_dev;
                    builder.add_edge(src_idx, dst_idx, is_runtime);
                }
            };

            link_dep_group("dependencies", false);
            link_dep_group("optionalDependencies", false);
            link_dep_group("devDependencies", true);
        }

        *out = std::move(builder.sbom);
        return true;
    }

    // npm lockfileVersion 1: recursive "dependencies" tree
    if (root.contains("dependencies") && root["dependencies"].is_object()) {
        const int root_idx = builder.add_component(top_name + "@" + top_ver, top_name, top_ver, "npm");
        parse_npm_v1_deps(root["dependencies"], root_idx, false, builder);
        *out = std::move(builder.sbom);
        return true;
    }

    set_error(err, "package-lock.json contains neither 'packages' nor 'dependencies'");
    return false;
}

bool parse_cargo_lock(const std::string& toml_content,
                      ParsedSBOM* out,
                      std::string* err) {
    if (!out) {
        set_error(err, "Output ParsedSBOM pointer is null");
        return false;
    }
    const std::string clean = strip_utf8_bom(toml_content);
    std::istringstream iss(clean);
    std::string line;

    std::vector<CargoPkg> pkgs;
    CargoPkg current;
    bool in_package = false;
    bool in_deps = false;

    auto flush_pkg = [&]() {
        if (in_package && !current.name.empty()) {
            pkgs.push_back(std::move(current));
            current = CargoPkg{};
        }
    };

    while (std::getline(iss, line)) {
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }
        const std::string t = trim(line);
        if (t.empty() || t[0] == '#') {
            continue;
        }
        if (t == "[[package]]") {
            flush_pkg();
            in_package = true;
            in_deps = false;
            continue;
        }
        if (t.front() == '[' && t.back() == ']') {
            flush_pkg();
            in_package = false;
            in_deps = false;
            continue;
        }
        if (!in_package) {
            continue;
        }
        if (in_deps) {
            if (t == "]") {
                in_deps = false;
                continue;
            }
            // Parse one or more quoted items on the line
            size_t pos = 0;
            while (pos < t.size()) {
                const size_t q1 = t.find('"', pos);
                if (q1 == std::string::npos) {
                    break;
                }
                const size_t q2 = t.find('"', q1 + 1);
                if (q2 == std::string::npos) {
                    break;
                }
                current.deps.push_back(t.substr(q1 + 1, q2 - q1 - 1));
                pos = q2 + 1;
            }
            if (t.find(']') != std::string::npos) {
                in_deps = false;
            }
            continue;
        }

        const size_t eq = t.find('=');
        if (eq == std::string::npos) {
            continue;
        }
        const std::string key = trim(t.substr(0, eq));
        const std::string val = trim(t.substr(eq + 1));
        if (key == "name") {
            current.name = unquote_toml_string(val);
        } else if (key == "version") {
            current.version = unquote_toml_string(val);
        } else if (key == "dependencies") {
            if (!val.empty() && val.front() == '[') {
                size_t pos = 0;
                while (pos < val.size()) {
                    const size_t q1 = val.find('"', pos);
                    if (q1 == std::string::npos) {
                        break;
                    }
                    const size_t q2 = val.find('"', q1 + 1);
                    if (q2 == std::string::npos) {
                        break;
                    }
                    current.deps.push_back(val.substr(q1 + 1, q2 - q1 - 1));
                    pos = q2 + 1;
                }
                if (val.find(']') == std::string::npos) {
                    in_deps = true;
                }
            }
        }
    }
    flush_pkg();

    if (pkgs.empty()) {
        set_error(err, "Cargo.lock contains no [[package]] entries");
        return false;
    }

    SbomBuilder builder("CARGO_LOCK");
    std::vector<int> pkg_indices(pkgs.size(), -1);
    std::unordered_map<std::string, std::vector<int>> by_name;
    std::unordered_map<std::string, int> by_name_ver;

    for (size_t i = 0; i < pkgs.size(); ++i) {
        const std::string ver = pkgs[i].version.empty() ? "0.0.0" : pkgs[i].version;
        const int idx = builder.add_component(pkgs[i].name + "@" + ver, pkgs[i].name, ver, "crates.io");
        pkg_indices[i] = idx;
        by_name[pkgs[i].name].push_back(idx);
        by_name_ver[pkgs[i].name + " " + ver] = idx;
    }

    for (size_t i = 0; i < pkgs.size(); ++i) {
        const int src_idx = pkg_indices[i];
        for (const std::string& dep_spec : pkgs[i].deps) {
            std::istringstream dss(dep_spec);
            std::string dep_name;
            std::string dep_ver;
            dss >> dep_name;
            if (dep_name.empty()) {
                continue;
            }
            dss >> dep_ver;
            // Strip optional "(registry+...)" if it appeared without a version token
            if (!dep_ver.empty() && dep_ver.front() == '(') {
                dep_ver.clear();
            }

            int dst_idx = -1;
            if (!dep_ver.empty()) {
                const auto it = by_name_ver.find(dep_name + " " + dep_ver);
                if (it != by_name_ver.end()) {
                    dst_idx = it->second;
                }
            }
            if (dst_idx < 0) {
                const auto it = by_name.find(dep_name);
                if (it != by_name.end() && !it->second.empty()) {
                    dst_idx = it->second.front();
                }
            }
            if (dst_idx >= 0) {
                builder.add_edge(src_idx, dst_idx, true);
            }
        }
    }

    *out = std::move(builder.sbom);
    return true;
}

bool parse_cyclonedx_json(const std::string& json_content,
                          ParsedSBOM* out,
                          std::string* err) {
    if (!out) {
        set_error(err, "Output ParsedSBOM pointer is null");
        return false;
    }
    json root;
    try {
        root = json::parse(strip_utf8_bom(json_content));
    } catch (const std::exception& ex) {
        set_error(err, std::string("Invalid CycloneDX JSON: ") + ex.what());
        return false;
    }
    if (!root.is_object()) {
        set_error(err, "CycloneDX JSON root must be an object");
        return false;
    }

    SbomBuilder builder("CYCLONEDX");
    std::unordered_map<std::string, int> ref_to_idx;

    auto register_component = [&](const json& comp) {
        if (!comp.is_object()) {
            return;
        }
        const std::string name = comp.value("name", std::string(""));
        if (name.empty()) {
            return;
        }
        const std::string version = comp.value("version", std::string("0.0.0"));
        const std::string purl = comp.value("purl", std::string(""));
        const std::string bom_ref = comp.value("bom-ref", purl.empty() ? (name + "@" + version) : purl);
        const std::string ecosystem = !purl.empty() ? ecosystem_from_purl(purl) : "Generic";

        const int idx = builder.add_component(bom_ref, name, version, ecosystem);
        if (idx >= 0) {
            if (!bom_ref.empty()) ref_to_idx[bom_ref] = idx;
            if (!purl.empty()) ref_to_idx[purl] = idx;
            ref_to_idx[name + "@" + version] = idx;
        }
    };

    if (root.contains("metadata") && root["metadata"].is_object() &&
        root["metadata"].contains("component")) {
        register_component(root["metadata"]["component"]);
    }
    if (root.contains("components") && root["components"].is_array()) {
        for (const json& comp : root["components"]) {
            register_component(comp);
        }
    }

    if (root.contains("dependencies") && root["dependencies"].is_array()) {
        for (const json& dep : root["dependencies"]) {
            if (!dep.is_object()) {
                continue;
            }
            const std::string src_ref = dep.value("ref", std::string(""));
            const auto src_it = ref_to_idx.find(src_ref);
            if (src_it == ref_to_idx.end()) {
                continue;
            }
            if (dep.contains("dependsOn") && dep["dependsOn"].is_array()) {
                for (const json& target : dep["dependsOn"]) {
                    if (!target.is_string()) {
                        continue;
                    }
                    const auto dst_it = ref_to_idx.find(target.get<std::string>());
                    if (dst_it != ref_to_idx.end()) {
                        builder.add_edge(src_it->second, dst_it->second, true);
                    }
                }
            }
        }
    }

    if (root.contains("vulnerabilities") && root["vulnerabilities"].is_array()) {
        for (const json& vuln : root["vulnerabilities"]) {
            if (!vuln.is_object()) {
                continue;
            }
            const std::string cve_id = vuln.value("id", std::string(""));
            const std::string description = vuln.value("description", std::string(""));
            double score = 0.0;
            std::string severity;
            if (vuln.contains("ratings") && vuln["ratings"].is_array() && !vuln["ratings"].empty()) {
                const json& r = vuln["ratings"][0];
                if (r.is_object()) {
                    if (r.contains("score") && r["score"].is_number()) {
                        score = r["score"].get<double>();
                    }
                    severity = r.value("severity", std::string(""));
                }
            }
            if (vuln.contains("affects") && vuln["affects"].is_array()) {
                for (const json& aff : vuln["affects"]) {
                    if (!aff.is_object()) {
                        continue;
                    }
                    const std::string ref = aff.value("ref", std::string(""));
                    const auto it = ref_to_idx.find(ref);
                    if (it != ref_to_idx.end()) {
                        builder.add_vuln(it->second, cve_id, score, severity, "", description);
                    }
                }
            }
        }
    }

    *out = std::move(builder.sbom);
    return true;
}

bool parse_csv_bundle(const std::string& nodes_csv,
                      const std::string& edges_csv,
                      const std::string& vulns_csv,
                      ParsedSBOM* out,
                      std::string* err) {
    if (!out) {
        set_error(err, "Output ParsedSBOM pointer is null");
        return false;
    }

    SbomBuilder builder("CSV");
    std::unordered_map<std::string, int> id_to_idx;

    // 1. Parse nodes.csv: id,name,version,ecosystem
    const auto node_rows = parse_csv_rows(nodes_csv);
    if (node_rows.size() < 2) {
        set_error(err, "nodes.csv must contain a header and at least one data row");
        return false;
    }
    for (size_t i = 1; i < node_rows.size(); ++i) {
        const auto& r = node_rows[i];
        if (r.size() < 3) {
            continue;
        }
        const std::string id = trim(r[0]);
        const std::string name = trim(r[1]);
        const std::string version = trim(r[2]);
        const std::string ecosystem = r.size() >= 4 ? trim(r[3]) : "Maven";
        const int idx = builder.add_component(id, name, version, ecosystem);
        if (idx >= 0 && !id.empty()) {
            id_to_idx[id] = idx;
        }
    }

    // 2. Parse edges.csv: src_id,dst_id,dep_scope
    const auto edge_rows = parse_csv_rows(edges_csv);
    for (size_t i = 1; i < edge_rows.size(); ++i) {
        const auto& r = edge_rows[i];
        if (r.size() < 2) {
            continue;
        }
        const std::string src_id = trim(r[0]);
        const std::string dst_id = trim(r[1]);
        const std::string scope = r.size() >= 3 ? to_upper_ascii(trim(r[2])) : "RUNTIME";
        const auto sit = id_to_idx.find(src_id);
        const auto dit = id_to_idx.find(dst_id);
        if (sit != id_to_idx.end() && dit != id_to_idx.end()) {
            builder.add_edge(sit->second, dit->second, scope != "DEV");
        }
    }

    // 3. Parse vulns.csv: inspect header to support both 6-column and legacy 5-column formats
    if (!trim(vulns_csv).empty()) {
        const auto vuln_rows = parse_csv_rows(vulns_csv);
        if (!vuln_rows.empty()) {
            const auto& hdr = vuln_rows[0];
            bool has_fixed_version = false;
            int fixed_col = -1;
            int desc_col = 4;
            for (size_t c = 0; c < hdr.size(); ++c) {
                const std::string col = to_lower_ascii(trim(hdr[c]));
                if (col == "fixed_version") {
                    has_fixed_version = true;
                    fixed_col = static_cast<int>(c);
                } else if (col == "description") {
                    desc_col = static_cast<int>(c);
                }
            }
            if (!has_fixed_version && hdr.size() >= 6) {
                has_fixed_version = true;
                fixed_col = 4;
                desc_col = 5;
            }

            for (size_t i = 1; i < vuln_rows.size(); ++i) {
                const auto& r = vuln_rows[i];
                if (r.size() < 4) {
                    continue;
                }
                const std::string cve_id = trim(r[0]);
                const std::string comp_id = trim(r[1]);
                const double cvss = std::strtod(trim(r[2]).c_str(), nullptr);
                const std::string severity = trim(r[3]);
                std::string fixed_ver;
                std::string desc;
                if (has_fixed_version && fixed_col >= 0 && static_cast<size_t>(fixed_col) < r.size()) {
                    fixed_ver = trim(r[fixed_col]);
                }
                if (desc_col >= 0 && static_cast<size_t>(desc_col) < r.size()) {
                    desc = trim(r[desc_col]);
                }
                const auto cit = id_to_idx.find(comp_id);
                if (cit != id_to_idx.end()) {
                    builder.add_vuln(cit->second, cve_id, cvss, severity, fixed_ver, desc);
                }
            }
        }
    }

    *out = std::move(builder.sbom);
    return true;
}

bool parse_auto_sbom_file(const std::string& filename,
                          const std::string& content,
                          ParsedSBOM* out,
                          std::string* err) {
    const std::string lower_name = to_lower_ascii(filename);
    const std::string clean = strip_utf8_bom(content);

    if (lower_name.find("cargo.lock") != std::string::npos ||
        lower_name.size() >= 5 && lower_name.substr(lower_name.size() - 5) == ".lock" &&
        clean.find("[[package]]") != std::string::npos) {
        return parse_cargo_lock(clean, out, err);
    }

    // Try JSON auto-detection
    const std::string trimmed = trim(clean);
    if (!trimmed.empty() && trimmed.front() == '{') {
        try {
            const json probe = json::parse(trimmed);
            if (probe.is_object()) {
                if (probe.value("bomFormat", std::string("")) == "CycloneDX") {
                    return parse_cyclonedx_json(clean, out, err);
                }
                if (probe.contains("lockfileVersion") || probe.contains("packages")) {
                    return parse_package_lock_json(clean, filename, out, err);
                }
            }
        } catch (const std::exception& ex) {
            set_error(err, std::string("Failed to parse JSON SBOM file: ") + ex.what());
            return false;
        }
    }

    if (clean.find("[[package]]") != std::string::npos) {
        return parse_cargo_lock(clean, out, err);
    }

    set_error(err, "Unsupported SBOM/lockfile format: " + filename);
    return false;
}
