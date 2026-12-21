#include "auth_util.h"
#include "osv_client.h"
#include "sbom_parser.h"

#include <cassert>
#include <cmath>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>

static std::string read_file_all(const std::string& path) {
    std::ifstream ifs(path, std::ios::binary);
    assert(ifs.is_open() && "Failed to open fixture file");
    std::ostringstream oss;
    oss << ifs.rdbuf();
    return oss.str();
}

static int find_comp(const ParsedSBOM& sbom, const std::string& name, const std::string& version = "") {
    for (size_t i = 0; i < sbom.components.size(); ++i) {
        if (sbom.components[i].name == name &&
            (version.empty() || sbom.components[i].version == version)) {
            return static_cast<int>(i);
        }
    }
    return -1;
}

static const ParsedDependency* find_edge(const ParsedSBOM& sbom, int src_idx, int dst_idx) {
    for (const auto& d : sbom.dependencies) {
        if (d.src_idx == src_idx && d.dst_idx == dst_idx) {
            return &d;
        }
    }
    return nullptr;
}

static void assert_all_indices_valid(const ParsedSBOM& sbom) {
    const int n = static_cast<int>(sbom.components.size());
    for (const auto& d : sbom.dependencies) {
        assert(d.src_idx >= 0 && d.src_idx < n);
        assert(d.dst_idx >= 0 && d.dst_idx < n);
    }
    for (const auto& v : sbom.vulnerabilities) {
        assert(v.comp_idx >= 0 && v.comp_idx < n);
    }
}

static void test_sha256_and_salted_password() {
    assert(sha256_hex("abc") ==
           "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    assert(sha256_hex("") ==
           "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");

    const std::string admin_hash = hash_password_salted("admin123", "vrsalt");
    const std::string analyst_hash = hash_password_salted("123456", "vrsalt");
    assert(admin_hash ==
           "vrsalt$af6c8cfb878dbe0809e9e22d00e530f1536c9a9d5c7cb8073f5162bd21ba1002");
    assert(analyst_hash ==
           "vrsalt$fed02b5619791f6e45a0f17e5e49d2af476c8819a872eb90c12d0c0f58488644");

    assert(verify_password_salted("admin123", admin_hash));
    assert(!verify_password_salted("wrong", admin_hash));
    assert(verify_password_salted("123456", analyst_hash));
    assert(!verify_password_salted("admin123", analyst_hash));
    assert(!verify_password_salted("admin123", "invalid_no_dollar"));

    SessionManager mgr;
    const std::string token = mgr.create_session(1, "admin", "ADMIN");
    assert(!token.empty());

    AuthSession s1{};
    assert(mgr.validate_token(token, &s1));
    assert(s1.user_id == 1 && s1.username == "admin" && s1.role == "ADMIN" && s1.token == token);

    AuthSession s2{};
    assert(mgr.validate_token("Bearer " + token, &s2));
    assert(s2.user_id == 1 && s2.username == "admin" && s2.role == "ADMIN" && s2.token == token);

    AuthSession s3{};
    assert(!mgr.validate_token("Bearer invalid-token", &s3));
    assert(!mgr.validate_token("", &s3));

    std::cout << "[PASS] test_sha256_and_salted_password\n";
}

static void test_parse_npm_lock_v3_scoped_and_nested() {
    const std::string json = R"({
      "name": "my-app",
      "version": "1.0.0",
      "lockfileVersion": 3,
      "requires": true,
      "packages": {
        "": {
          "name": "my-app",
          "version": "1.0.0",
          "dependencies": {
            "@babel/core": "^7.0.0",
            "foo": "^1.0.0"
          },
          "devDependencies": {
            "jest": "^29.0.0"
          }
        },
        "node_modules/@babel/core": {
          "version": "7.22.0",
          "dependencies": {
            "semver": "^7.5.0"
          }
        },
        "node_modules/semver": {
          "version": "7.5.4"
        },
        "node_modules/foo": {
          "version": "1.0.0",
          "dependencies": {
            "semver": "^6.3.0"
          }
        },
        "node_modules/foo/node_modules/semver": {
          "version": "6.3.1"
        },
        "node_modules/jest": {
          "version": "29.5.0",
          "dev": true
        }
      }
    })";

    ParsedSBOM sbom;
    std::string err;
    assert(parse_package_lock_json(json, "fallback-app", &sbom, &err));
    assert(sbom.detected_source_type == "NPM_LOCK");
    assert_all_indices_valid(sbom);

    const int root = find_comp(sbom, "my-app", "1.0.0");
    const int babel = find_comp(sbom, "@babel/core", "7.22.0");
    const int foo = find_comp(sbom, "foo", "1.0.0");
    const int semver7 = find_comp(sbom, "semver", "7.5.4");
    const int semver6 = find_comp(sbom, "semver", "6.3.1");
    const int jest = find_comp(sbom, "jest", "29.5.0");

    assert(root >= 0 && babel >= 0 && foo >= 0 && semver7 >= 0 && semver6 >= 0 && jest >= 0);
    assert(sbom.components[babel].ecosystem == "npm");

    const auto* e_root_babel = find_edge(sbom, root, babel);
    const auto* e_root_foo = find_edge(sbom, root, foo);
    const auto* e_root_jest = find_edge(sbom, root, jest);
    const auto* e_babel_s7 = find_edge(sbom, babel, semver7);
    const auto* e_foo_s6 = find_edge(sbom, foo, semver6);

    assert(e_root_babel && e_root_babel->is_runtime);
    assert(e_root_foo && e_root_foo->is_runtime);
    assert(e_root_jest && !e_root_jest->is_runtime);
    assert(e_babel_s7 && e_babel_s7->is_runtime);
    assert(e_foo_s6 && e_foo_s6->is_runtime);
    assert(find_edge(sbom, foo, semver7) == nullptr);
    assert(find_edge(sbom, babel, semver6) == nullptr);

    std::cout << "[PASS] test_parse_npm_lock_v3_scoped_and_nested\n";
}

static void test_parse_npm_lock_v1_recursive() {
    const std::string json = R"({
      "name": "legacy-app",
      "version": "0.1.0",
      "lockfileVersion": 1,
      "dependencies": {
        "express": {
          "version": "4.17.1",
          "dependencies": {
            "debug": {
              "version": "2.6.9"
            }
          }
        },
        "mocha": {
          "version": "9.0.0",
          "dev": true
        }
      }
    })";

    ParsedSBOM sbom;
    std::string err;
    assert(parse_package_lock_json(json, "legacy-fallback", &sbom, &err));
    assert(sbom.detected_source_type == "NPM_LOCK");
    assert_all_indices_valid(sbom);

    const int root = find_comp(sbom, "legacy-app", "0.1.0");
    const int express = find_comp(sbom, "express", "4.17.1");
    const int debug = find_comp(sbom, "debug", "2.6.9");
    const int mocha = find_comp(sbom, "mocha", "9.0.0");
    assert(root >= 0 && express >= 0 && debug >= 0 && mocha >= 0);

    const auto* e1 = find_edge(sbom, root, express);
    const auto* e2 = find_edge(sbom, express, debug);
    const auto* e3 = find_edge(sbom, root, mocha);
    assert(e1 && e1->is_runtime);
    assert(e2 && e2->is_runtime);
    assert(e3 && !e3->is_runtime);

    std::cout << "[PASS] test_parse_npm_lock_v1_recursive\n";
}

static void test_parse_cargo_lock_multiversion() {
    const std::string toml =
        "version = 3\r\n"
        "\r\n"
        "[[package]]\r\n"
        "name = \"my-bin\"\r\n"
        "version = \"0.1.0\"\r\n"
        "dependencies = [\r\n"
        " \"macro-a\",\r\n"
        " \"macro-b\",\r\n"
        " \"tokio 1.28.2 (registry+https://github.com/rust-lang/crates.io-index)\",\r\n"
        "]\r\n"
        "\r\n"
        "[[package]]\r\n"
        "name = \"macro-a\"\r\n"
        "version = \"1.0.0\"\r\n"
        "dependencies = [\r\n"
        " \"syn 1.0.109\",\r\n"
        "]\r\n"
        "\r\n"
        "[[package]]\r\n"
        "name = \"macro-b\"\r\n"
        "version = \"2.0.0\"\r\n"
        "dependencies = [\r\n"
        " \"syn 2.0.48\",\r\n"
        "]\r\n"
        "\r\n"
        "[[package]]\r\n"
        "name = \"syn\"\r\n"
        "version = \"1.0.109\"\r\n"
        "source = \"registry+https://github.com/rust-lang/crates.io-index\"\r\n"
        "\r\n"
        "[[package]]\r\n"
        "name = \"syn\"\r\n"
        "version = \"2.0.48\"\r\n"
        "source = \"registry+https://github.com/rust-lang/crates.io-index\"\r\n"
        "\r\n"
        "[[package]]\r\n"
        "name = \"tokio\"\r\n"
        "version = \"1.28.2\"\r\n"
        "source = \"registry+https://github.com/rust-lang/crates.io-index\"\r\n";

    ParsedSBOM sbom;
    std::string err;
    assert(parse_cargo_lock(toml, &sbom, &err));
    assert(sbom.detected_source_type == "CARGO_LOCK");
    assert_all_indices_valid(sbom);

    const int mybin = find_comp(sbom, "my-bin", "0.1.0");
    const int macro_a = find_comp(sbom, "macro-a", "1.0.0");
    const int macro_b = find_comp(sbom, "macro-b", "2.0.0");
    const int syn1 = find_comp(sbom, "syn", "1.0.109");
    const int syn2 = find_comp(sbom, "syn", "2.0.48");
    const int tokio = find_comp(sbom, "tokio", "1.28.2");
    assert(mybin >= 0 && macro_a >= 0 && macro_b >= 0 && syn1 >= 0 && syn2 >= 0 && tokio >= 0);
    assert(sbom.components[syn1].ecosystem == "crates.io");

    const auto* e_a_s1 = find_edge(sbom, macro_a, syn1);
    const auto* e_b_s2 = find_edge(sbom, macro_b, syn2);
    const auto* e_bin_tokio = find_edge(sbom, mybin, tokio);
    assert(e_a_s1 && e_a_s1->is_runtime);
    assert(e_b_s2 && e_b_s2->is_runtime);
    assert(e_bin_tokio && e_bin_tokio->is_runtime);
    assert(find_edge(sbom, macro_a, syn2) == nullptr);
    assert(find_edge(sbom, macro_b, syn1) == nullptr);

    std::cout << "[PASS] test_parse_cargo_lock_multiversion\n";
}

static void test_parse_cyclonedx_and_csv() {
    const std::string cdx = R"({
      "bomFormat": "CycloneDX",
      "specVersion": "1.5",
      "metadata": {
        "component": {
          "bom-ref": "app-root",
          "name": "order-svc",
          "version": "1.0.0",
          "purl": "pkg:maven/com.example/order-svc@1.0.0"
        }
      },
      "components": [
        {
          "bom-ref": "log4j-ref",
          "name": "log4j-core",
          "version": "2.14.1",
          "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"
        },
        {
          "bom-ref": "lodash-ref",
          "name": "lodash",
          "version": "4.17.20",
          "purl": "pkg:npm/lodash@4.17.20"
        }
      ],
      "dependencies": [
        { "ref": "app-root", "dependsOn": ["log4j-ref", "lodash-ref"] }
      ],
      "vulnerabilities": [
        {
          "id": "CVE-2021-44228",
          "description": "Log4Shell RCE",
          "ratings": [{ "score": 10.0, "severity": "critical" }],
          "affects": [{ "ref": "log4j-ref" }]
        }
      ]
    })";

    ParsedSBOM sbom;
    std::string err;
    assert(parse_cyclonedx_json(cdx, &sbom, &err));
    assert(sbom.detected_source_type == "CYCLONEDX");
    assert_all_indices_valid(sbom);

    const int root = find_comp(sbom, "order-svc", "1.0.0");
    const int log4j = find_comp(sbom, "log4j-core", "2.14.1");
    const int lodash = find_comp(sbom, "lodash", "4.17.20");
    assert(root >= 0 && log4j >= 0 && lodash >= 0);
    assert(sbom.components[log4j].ecosystem == "Maven");
    assert(sbom.components[lodash].ecosystem == "npm");
    assert(find_edge(sbom, root, log4j) && find_edge(sbom, root, log4j)->is_runtime);
    assert(find_edge(sbom, root, lodash) && find_edge(sbom, root, lodash)->is_runtime);
    assert(sbom.vulnerabilities.size() == 1);
    assert(sbom.vulnerabilities[0].comp_idx == log4j);
    assert(sbom.vulnerabilities[0].cve_id == "CVE-2021-44228");
    assert(sbom.vulnerabilities[0].severity == "CRITICAL");
    assert(std::fabs(sbom.vulnerabilities[0].cvss_score - 10.0) < 0.01);

    // 6-column CSV with CRLF, duplicate edge (DEV then RUNTIME -> RUNTIME wins), quoted comma
    const std::string nodes_csv =
        "id,name,version,ecosystem\r\n"
        "1,log4j-core,2.14.1,Maven\r\n"
        "2,pay-svc,3.0.0,Maven\r\n";
    const std::string edges_csv =
        "src_id,dst_id,dep_scope\r\n"
        "2,1,DEV\r\n"
        "2,1,RUNTIME\r\n";
    const std::string vulns_6col =
        "cve_id,component_id,cvss_score,severity,fixed_version,description\r\n"
        "CVE-2021-44228,1,10.0,CRITICAL,2.17.1,\"JNDI lookup, remote code execution\"\r\n";

    ParsedSBOM csv6;
    assert(parse_csv_bundle(nodes_csv, edges_csv, vulns_6col, &csv6, &err));
    assert(csv6.detected_source_type == "CSV");
    assert(csv6.components.size() == 2);
    assert(csv6.dependencies.size() == 1);
    assert(csv6.dependencies[0].is_runtime == true);
    assert(csv6.vulnerabilities.size() == 1);
    assert(csv6.vulnerabilities[0].fixed_version == "2.17.1");
    assert(csv6.vulnerabilities[0].description == "JNDI lookup, remote code execution");

    // 5-column legacy CSV
    const std::string vulns_5col =
        "cve_id,component_id,cvss_score,severity,description\r\n"
        "CVE-2021-44228,1,10.0,CRITICAL,Log4Shell legacy row\r\n";

    ParsedSBOM csv5;
    assert(parse_csv_bundle(nodes_csv, edges_csv, vulns_5col, &csv5, &err));
    assert(csv5.vulnerabilities.size() == 1);
    assert(csv5.vulnerabilities[0].fixed_version.empty());
    assert(csv5.vulnerabilities[0].description == "Log4Shell legacy row");

    std::cout << "[PASS] test_parse_cyclonedx_and_csv\n";
}

static void test_parse_real_sample_files() {
    std::string err;

    // 1. sample-package-lock.json
    {
        ParsedSBOM sbom;
        const std::string content = read_file_all("D:/VulnRipple/data/samples/sample-package-lock.json");
        assert(parse_auto_sbom_file("sample-package-lock.json", content, &sbom, &err));
        assert(sbom.detected_source_type == "NPM_LOCK");
        assert_all_indices_valid(sbom);
        const int root = find_comp(sbom, "vulnripple-demo-web", "1.2.0");
        const int auth = find_comp(sbom, "@acme/auth-client", "1.0.4");
        const int semver = find_comp(sbom, "semver", "7.3.5");
        const int minimist = find_comp(sbom, "minimist", "1.2.5");
        assert(root >= 0 && auth >= 0 && semver >= 0 && minimist >= 0);
        assert(find_edge(sbom, auth, semver) && find_edge(sbom, auth, semver)->is_runtime);
        assert(find_edge(sbom, root, minimist) && !find_edge(sbom, root, minimist)->is_runtime);
    }

    // 2. sample-Cargo.lock
    {
        ParsedSBOM sbom;
        const std::string content = read_file_all("D:/VulnRipple/data/samples/sample-Cargo.lock");
        assert(parse_auto_sbom_file("sample-Cargo.lock", content, &sbom, &err));
        assert(sbom.detected_source_type == "CARGO_LOCK");
        assert_all_indices_valid(sbom);
        const int agent = find_comp(sbom, "vulnripple-agent", "0.4.0");
        const int tokio = find_comp(sbom, "tokio", "1.18.0");
        const int bytes = find_comp(sbom, "bytes", "1.2.1");
        assert(agent >= 0 && tokio >= 0 && bytes >= 0);
        assert(find_edge(sbom, agent, tokio) && find_edge(sbom, agent, tokio)->is_runtime);
        assert(find_edge(sbom, tokio, bytes) && find_edge(sbom, tokio, bytes)->is_runtime);
    }

    // 3. sample-bom.cdx.json
    {
        ParsedSBOM sbom;
        const std::string content = read_file_all("D:/VulnRipple/data/samples/sample-bom.cdx.json");
        assert(parse_auto_sbom_file("sample-bom.cdx.json", content, &sbom, &err));
        assert(sbom.detected_source_type == "CYCLONEDX");
        assert_all_indices_valid(sbom);
        const int log4j = find_comp(sbom, "log4j-core", "2.14.1");
        const int axios = find_comp(sbom, "axios", "0.21.1");
        const int hyper = find_comp(sbom, "hyper", "0.14.18");
        const int requests = find_comp(sbom, "requests", "2.30.0");
        assert(log4j >= 0 && axios >= 0 && hyper >= 0 && requests >= 0);
        assert(sbom.components[log4j].ecosystem == "Maven");
        assert(sbom.components[axios].ecosystem == "npm");
        assert(sbom.components[hyper].ecosystem == "crates.io");
        assert(sbom.components[requests].ecosystem == "PyPI");
        assert(sbom.vulnerabilities.size() == 1);
        assert(sbom.vulnerabilities[0].cve_id == "CVE-2021-44228");
    }

    // 4. data/demo_set CSV bundle
    {
        ParsedSBOM sbom;
        const std::string nodes = read_file_all("D:/VulnRipple/data/demo_set/nodes.csv");
        const std::string edges = read_file_all("D:/VulnRipple/data/demo_set/edges.csv");
        const std::string vulns = read_file_all("D:/VulnRipple/data/demo_set/vulns.csv");
        assert(parse_csv_bundle(nodes, edges, vulns, &sbom, &err));
        assert(sbom.detected_source_type == "CSV");
        assert_all_indices_valid(sbom);
        assert(sbom.components.size() >= 10);
        assert(sbom.dependencies.size() >= 10);
        assert(sbom.vulnerabilities.size() == 5);
        assert(sbom.vulnerabilities[0].fixed_version == "2.17.1");
    }

    std::cout << "[PASS] test_parse_real_sample_files\n";
}

static void test_osv_detail_handles_vector_moderate_and_no_fix() {
    // 1. Real OSV JSON shape with CVE alias, CVSS 3.1 vector (10.0 CRITICAL), and fixed event
    const std::string log4j_json = R"({
      "id": "GHSA-jfh8-c2jp-5v3q",
      "aliases": ["CVE-2021-44228"],
      "summary": "Apache Log4j2 JNDI features do not protect against attacker controlled LDAP and other JNDI related endpoints.",
      "severity": [
        {
          "type": "CVSS_V3",
          "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"
        }
      ],
      "affected": [
        {
          "package": {
            "name": "org.apache.logging.log4j:log4j-core",
            "ecosystem": "Maven"
          },
          "ranges": [
            {
              "type": "ECOSYSTEM",
              "events": [
                { "introduced": "2.0-beta9" },
                { "fixed": "2.15.0" }
              ]
            }
          ]
        }
      ]
    })";

    const OsvMatchedVuln m1 = parse_osv_vuln_detail_json(log4j_json, 42, "log4j-core");
    assert(m1.component_db_id == 42);
    assert(m1.cve_id == "CVE-2021-44228");
    assert(m1.cvss_score >= 9.0);
    assert(std::fabs(m1.cvss_score - 10.0) < 0.01);
    assert(m1.severity == "CRITICAL");
    assert(m1.fixed_version == "2.15.0");
    assert(!m1.description.empty());

    // 2. Advisory without CVE alias, no severity[], database_specific.severity == "MODERATE", no fixed event
    const std::string ghsa_json = R"({
      "id": "GHSA-xxxx-yyyy",
      "summary": "Moderate advisory with no fix yet",
      "database_specific": {
        "severity": "MODERATE"
      },
      "affected": [
        {
          "package": {
            "name": "some-pkg",
            "ecosystem": "npm"
          },
          "ranges": [
            {
              "type": "SEMVER",
              "events": [
                { "introduced": "0" }
              ]
            }
          ]
        }
      ]
    })";

    const OsvMatchedVuln m2 = parse_osv_vuln_detail_json(ghsa_json, 7, "some-pkg");
    assert(m2.component_db_id == 7);
    assert(m2.cve_id == "GHSA-xxxx-yyyy");
    assert(m2.severity == "MEDIUM");
    assert(std::fabs(m2.cvss_score - 5.5) < 0.01);
    assert(m2.fixed_version.empty());

    std::cout << "[PASS] test_osv_detail_handles_vector_moderate_and_no_fix\n";
}

static void test_osv_ecosystem_and_querybatch() {
    assert(normalize_osv_ecosystem("maven") == "Maven");
    assert(normalize_osv_ecosystem("Maven") == "Maven");
    assert(normalize_osv_ecosystem("npm") == "npm");
    assert(normalize_osv_ecosystem("NPM") == "npm");
    assert(normalize_osv_ecosystem("crates.io") == "crates.io");
    assert(normalize_osv_ecosystem("cargo") == "crates.io");
    assert(normalize_osv_ecosystem("Cargo") == "crates.io");
    assert(normalize_osv_ecosystem("pypi") == "PyPI");
    assert(normalize_osv_ecosystem("PyPI") == "PyPI");
    assert(normalize_osv_ecosystem("python") == "PyPI");
    assert(normalize_osv_ecosystem("go") == "Go");
    assert(normalize_osv_ecosystem("golang") == "Go");
    assert(normalize_osv_ecosystem("nuget") == "NuGet");
    assert(normalize_osv_ecosystem("debian") == "Debian");
    assert(normalize_osv_ecosystem("apt") == "Debian");
    assert(normalize_osv_ecosystem("CustomEco") == "CustomEco");

    std::vector<OsvQueryItem> batch = {
        {1, "lodash", "4.17.20", "npm"},
        {2, "tokio", "1.18.0", "cargo"},
    };
    const std::string body = build_osv_querybatch_json(batch);
    assert(body.find("\"queries\"") != std::string::npos);
    assert(body.find("\"lodash\"") != std::string::npos);
    assert(body.find("\"4.17.20\"") != std::string::npos);
    assert(body.find("\"npm\"") != std::string::npos);
    assert(body.find("\"tokio\"") != std::string::npos);
    assert(body.find("\"crates.io\"") != std::string::npos);

    std::cout << "[PASS] test_osv_ecosystem_and_querybatch\n";
}

static void test_osv_cvss_vector_scope_and_numeric_score() {
    // Scope Unchanged with PR:L -> 8.8 HIGH
    const std::string su_json = R"({
      "id": "CVE-2023-0001",
      "severity": [{ "type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H" }]
    })";
    const OsvMatchedVuln su = parse_osv_vuln_detail_json(su_json, 1, "pkg-a");
    assert(std::fabs(su.cvss_score - 8.8) < 0.01);
    assert(su.severity == "HIGH");

    // Scope Changed with PR:L -> 9.9 CRITICAL (distinct PR weight under S:C)
    const std::string sc_json = R"({
      "id": "CVE-2023-0002",
      "severity": [{ "type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H" }]
    })";
    const OsvMatchedVuln sc = parse_osv_vuln_detail_json(sc_json, 2, "pkg-b");
    assert(std::fabs(sc.cvss_score - 9.9) < 0.01);
    assert(sc.severity == "CRITICAL");

    // Numeric string score
    const std::string num_json = R"({
      "id": "CVE-2023-0003",
      "severity": [{ "type": "CVSS_V3", "score": "7.5" }]
    })";
    const OsvMatchedVuln nm = parse_osv_vuln_detail_json(num_json, 3, "pkg-c");
    assert(std::fabs(nm.cvss_score - 7.5) < 0.01);
    assert(nm.severity == "HIGH");

    // Zero impact vector -> 0.0 LOW
    const std::string zero_json = R"({
      "id": "CVE-2023-0004",
      "severity": [{ "type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N" }]
    })";
    const OsvMatchedVuln zr = parse_osv_vuln_detail_json(zero_json, 4, "pkg-d");
    assert(std::fabs(zr.cvss_score - 0.0) < 0.01);
    assert(zr.severity == "LOW");

    // Package-specific fixed_version selection across multiple affected entries
    const std::string multi_pkg_json = R"({
      "id": "CVE-2023-0005",
      "database_specific": { "severity": "HIGH" },
      "affected": [
        {
          "package": { "name": "other-pkg", "ecosystem": "npm" },
          "ranges": [{ "type": "SEMVER", "events": [{ "introduced": "0" }, { "fixed": "9.9.9" }] }]
        },
        {
          "package": { "name": "target-pkg", "ecosystem": "npm" },
          "ranges": [{ "type": "SEMVER", "events": [{ "introduced": "1.0.0" }, { "fixed": "2.3.4" }] }]
        }
      ]
    })";
    const OsvMatchedVuln mp = parse_osv_vuln_detail_json(multi_pkg_json, 5, "target-pkg");
    assert(mp.fixed_version == "2.3.4");
    assert(mp.severity == "HIGH");
    assert(std::fabs(mp.cvss_score - 7.5) < 0.01);

    std::cout << "[PASS] test_osv_cvss_vector_scope_and_numeric_score\n";
}

int main() {
    test_sha256_and_salted_password();
    test_parse_npm_lock_v3_scoped_and_nested();
    test_parse_npm_lock_v1_recursive();
    test_parse_cargo_lock_multiversion();
    test_parse_cyclonedx_and_csv();
    test_parse_real_sample_files();
    test_osv_detail_handles_vector_moderate_and_no_fix();
    test_osv_ecosystem_and_querybatch();
    test_osv_cvss_vector_scope_and_numeric_score();
    std::cout << "All SBOM, Auth & OSV tests passed!\n";
    return 0;
}
