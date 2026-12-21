#!/usr/bin/env python3
"""Deterministic dataset generator for VulnRipple.

Generates:
  - data/demo_set/{nodes.csv, edges.csv, vulns.csv}   (42 nodes, 68 edges, 5 CVEs)
  - data/real_set/{nodes.csv, edges.csv, vulns.csv}   (900 nodes, ~2100 edges, 18 CVEs)
  - data/samples/{sample-package-lock.json, sample-Cargo.lock, sample-bom.cdx.json}

All output files are written in UTF-8 without BOM.
"""

from __future__ import annotations

import csv
import json
import os
import random
from pathlib import Path
from typing import List, Tuple

ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT / "data"


def write_csv(path: Path, header: List[str], rows: List[Tuple]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(header)
        writer.writerows(rows)


def generate_demo_set() -> Tuple[int, int, int]:
    # Exactly 42 nodes: (id, name, version, ecosystem)
    nodes = [
        # Core vulnerable / foundational libraries (1-8)
        (1, "log4j-core", "2.14.1", "Maven"),
        (2, "log4j-api", "2.14.1", "Maven"),
        (3, "openssl", "3.0.0", "APT"),
        (4, "jackson-databind", "2.12.3", "Maven"),
        (5, "jackson-core", "2.12.3", "Maven"),
        (6, "spring-core", "5.3.17", "Maven"),
        (7, "fastjson", "1.2.80", "Maven"),
        (8, "slf4j-api", "1.7.36", "Maven"),
        # Infrastructure / middleware libraries (9-16)
        (9, "netty-handler", "4.1.72", "Maven"),
        (10, "okhttp", "4.9.3", "Maven"),
        (11, "jedis", "3.8.0", "Maven"),
        (12, "kafka-clients", "3.0.0", "Maven"),
        (13, "mybatis-plus", "3.4.3", "Maven"),
        (14, "grpc-netty", "1.44.0", "Maven"),
        (15, "spring-boot-starter-web", "2.6.5", "Maven"),
        (16, "libcurl", "7.81.0", "APT"),
        # High-fan-out internal hubs & cycle pair (17-22)
        (17, "company-auth-sdk", "2.0.0", "Maven"),
        (18, "rpc-common", "1.5.0", "Maven"),
        (19, "logging-bridge", "1.2.0", "Maven"),
        (20, "config-client", "2.1.0", "Maven"),
        (21, "legacy-cycle-a", "1.0", "Maven"),
        (22, "legacy-cycle-b", "1.0", "Maven"),
        # Domain middleware / shared services (23-29)
        (23, "tls-wrapper", "1.4.2", "Maven"),
        (24, "audit-logger", "1.1.0", "Maven"),
        (25, "crypto-util", "2.3.1", "Maven"),
        (26, "message-bus", "3.0.2", "Maven"),
        (27, "cache-adapter", "1.8.0", "Maven"),
        (28, "trace-agent", "0.9.5", "Maven"),
        (29, "schema-validator", "1.3.0", "Maven"),
        # Top-level microservices (30-37)
        (30, "api-gateway", "4.2.0", "Maven"),
        (31, "pay-gateway", "3.1.0", "Maven"),
        (32, "order-service", "2.8.0", "Maven"),
        (33, "user-center", "3.4.1", "Maven"),
        (34, "risk-engine", "1.9.0", "Maven"),
        (35, "billing-service", "2.2.0", "Maven"),
        (36, "notification-svc", "1.6.3", "Maven"),
        (37, "report-portal", "1.5.0", "Maven"),
        # Test / DEV-only tooling & isolated services (38-42)
        (38, "unit-test-runner", "2.0.0", "Maven"),
        (39, "mock-http-server", "1.3.1", "Maven"),
        (40, "perf-benchmark-cli", "0.8.0", "Maven"),
        (41, "docs-generator", "1.0.2", "npm"),
        (42, "admin-console-ui", "2.4.0", "npm"),
    ]
    assert len(nodes) == 42

    # Exactly 68 directed edges: (src_id, dst_id, dep_scope)
    # Semantics: src_id depends on dst_id.
    edges = [
        # Foundational internal links (6)
        (1, 2, "RUNTIME"),   # log4j-core -> log4j-api
        (4, 5, "RUNTIME"),   # jackson-databind -> jackson-core
        (9, 3, "RUNTIME"),   # netty-handler -> openssl
        (16, 3, "RUNTIME"),  # libcurl -> openssl
        (14, 9, "RUNTIME"),  # grpc-netty -> netty-handler
        (15, 6, "RUNTIME"),  # spring-boot-starter-web -> spring-core
        # Hub 1: company-auth-sdk (17) depends on core libs (5)
        (17, 1, "RUNTIME"),  # company-auth-sdk -> log4j-core (hop 1)
        (17, 4, "RUNTIME"),
        (17, 6, "RUNTIME"),
        (17, 8, "RUNTIME"),
        (17, 25, "RUNTIME"),
        # Hub 2: rpc-common (18) depends on core libs (5)
        (18, 1, "RUNTIME"),  # rpc-common -> log4j-core (hop 1)
        (18, 14, "RUNTIME"),
        (18, 12, "RUNTIME"),
        (18, 7, "RUNTIME"),
        (18, 19, "RUNTIME"),
        # Other direct hop-1 dependents of log4j-core / openssl / core libs (8)
        (19, 1, "RUNTIME"),  # logging-bridge -> log4j-core (hop 1)
        (24, 19, "RUNTIME"), # audit-logger -> logging-bridge (hop 2)
        (23, 3, "RUNTIME"),  # tls-wrapper -> openssl
        (25, 3, "RUNTIME"),  # crypto-util -> openssl
        (20, 4, "RUNTIME"),  # config-client -> jackson-databind
        (26, 12, "RUNTIME"), # message-bus -> kafka-clients
        (27, 11, "RUNTIME"), # cache-adapter -> jedis
        (28, 8, "RUNTIME"),  # trace-agent -> slf4j-api
        # Cycle pair: legacy-cycle-a (21) <-> legacy-cycle-b (22) (3)
        (21, 1, "RUNTIME"),  # legacy-cycle-a -> log4j-core (hop 1)
        (21, 22, "RUNTIME"), # cycle edge A -> B
        (22, 21, "RUNTIME"), # cycle edge B -> A
        # Mid-layer connections (6)
        (24, 20, "RUNTIME"),
        (26, 18, "RUNTIME"), # message-bus -> rpc-common (hop 2)
        (28, 19, "RUNTIME"), # trace-agent -> logging-bridge (hop 2)
        (29, 4, "RUNTIME"),
        (29, 7, "RUNTIME"),
        (13, 6, "RUNTIME"),
        # Microservices depending on Hub 1 (company-auth-sdk), Hub 2 (rpc-common), and cycle (22)
        (30, 17, "RUNTIME"), # api-gateway -> company-auth-sdk (hop 2)
        (30, 18, "RUNTIME"), # api-gateway -> rpc-common (hop 2)
        (30, 15, "RUNTIME"),
        (30, 23, "RUNTIME"),
        (31, 17, "RUNTIME"), # pay-gateway -> company-auth-sdk (hop 2)
        (31, 18, "RUNTIME"), # pay-gateway -> rpc-common (hop 2)
        (31, 25, "RUNTIME"),
        (32, 17, "RUNTIME"), # order-service -> company-auth-sdk (hop 2, RUNTIME path!)
        (32, 26, "RUNTIME"), # order-service -> message-bus (hop 3)
        (32, 13, "RUNTIME"),
        (33, 17, "RUNTIME"), # user-center -> company-auth-sdk (hop 2)
        (33, 27, "RUNTIME"),
        (34, 18, "RUNTIME"), # risk-engine -> rpc-common (hop 2)
        (34, 29, "RUNTIME"),
        (34, 21, "RUNTIME"), # risk-engine -> legacy-cycle-a (depends on cycle!)
        (35, 17, "RUNTIME"), # billing-service -> company-auth-sdk (hop 2)
        (35, 24, "RUNTIME"), # billing-service -> audit-logger (hop 3)
        (36, 26, "RUNTIME"), # notification-svc -> message-bus (hop 3)
        (36, 28, "RUNTIME"),
        (37, 32, "RUNTIME"), # report-portal -> order-service (hop 4!)
        (37, 35, "RUNTIME"), # report-portal -> billing-service (hop 4!)
        (37, 29, "RUNTIME"),
        # Additional RUNTIME edges to reach 61 RUNTIME + 7 DEV = 68 edges (6)
        (31, 24, "RUNTIME"),
        (33, 15, "RUNTIME"),
        (34, 20, "RUNTIME"),
        (35, 13, "RUNTIME"),
        (42, 30, "RUNTIME"), # admin-console-ui -> api-gateway (hop 3)
        (42, 37, "RUNTIME"), # admin-console-ui -> report-portal (hop 5 / max depth)
        # Exactly 7 DEV test dependency edges (including 1 dual-path DEV+RUNTIME case on order-service)
        (32, 1, "DEV"),      # DUAL-PATH CASE: order-service -> log4j-core via DEV (also RUNTIME via hub 17!)
        (38, 1, "DEV"),      # unit-test-runner -> log4j-core (DEV only -> pruned)
        (39, 1, "DEV"),      # mock-http-server -> log4j-core (DEV only -> pruned)
        (40, 16, "DEV"),     # perf-benchmark-cli -> libcurl (DEV only -> pruned from openssl)
        (40, 38, "DEV"),     # perf-benchmark-cli -> unit-test-runner (DEV chain)
        (41, 39, "DEV"),     # docs-generator -> mock-http-server (DEV chain)
        (37, 41, "DEV"),     # report-portal -> docs-generator (DEV only)
    ]

    # Integrity checks
    assert len(edges) == 68, f"Expected 68 demo edges, got {len(edges)}"
    edge_pairs = [(s, d) for s, d, _ in edges]
    assert len(edge_pairs) == len(set(edge_pairs)), "Duplicate edge detected in demo_set"
    dev_count = sum(1 for _, _, sc in edges if sc == "DEV")
    assert dev_count == 7, f"Expected 7 DEV edges in demo_set, got {dev_count}"

    # Exactly 5 real CVEs (6 columns with fixed_version)
    vulns = [
        (
            "CVE-2021-44228",
            1,
            10.0,
            "CRITICAL",
            "2.17.1",
            "Apache Log4j2 JNDI features used in configuration allow unauthenticated remote code execution (Log4Shell).",
        ),
        (
            "CVE-2022-3602",
            3,
            7.5,
            "HIGH",
            "3.0.7",
            "OpenSSL X.509 email address 4-byte buffer overflow in Punycode decoding can cause crash or RCE.",
        ),
        (
            "CVE-2020-36518",
            4,
            7.5,
            "HIGH",
            "2.12.6.1",
            "jackson-databind Java StackOverflow exception and denial of service via large nesting depth.",
        ),
        (
            "CVE-2022-22965",
            6,
            9.8,
            "CRITICAL",
            "5.3.18",
            "Spring Framework RCE via Data Binding on JDK 9+ (Spring4Shell).",
        ),
        (
            "CVE-2022-25845",
            7,
            9.8,
            "CRITICAL",
            "1.2.83",
            "Fastjson autoType bypass allows arbitrary code execution during deserialization.",
        ),
    ]

    out_dir = DATA_DIR / "demo_set"
    write_csv(out_dir / "nodes.csv", ["id", "name", "version", "ecosystem"], nodes)
    write_csv(out_dir / "edges.csv", ["src_id", "dst_id", "dep_scope"], edges)
    write_csv(
        out_dir / "vulns.csv",
        ["cve_id", "component_id", "cvss_score", "severity", "fixed_version", "description"],
        vulns,
    )
    return len(nodes), len(edges), len(vulns)


def generate_real_set() -> Tuple[int, int, int]:
    rng = random.Random(20261221)
    total_nodes = 900
    target_edges = 2100

    # Anchor 18 real open-source vulnerable components at IDs 1..18
    anchor_specs = [
        ("log4j-core", "2.14.1", "Maven", "CVE-2021-44228", 10.0, "CRITICAL", "2.17.1",
         "Apache Log4j2 JNDI lookup remote code execution vulnerability."),
        ("spring-core", "5.3.17", "Maven", "CVE-2022-22965", 9.8, "CRITICAL", "5.3.18",
         "Spring Framework RCE via Data Binding on JDK 9+ (Spring4Shell)."),
        ("openssl", "3.0.0", "APT", "CVE-2022-3602", 7.5, "HIGH", "3.0.7",
         "OpenSSL X.509 email address buffer overflow in Punycode decoding."),
        ("jackson-databind", "2.12.3", "Maven", "CVE-2020-36518", 7.5, "HIGH", "2.12.6.1",
         "jackson-databind denial of service via deeply nested JSON."),
        ("fastjson", "1.2.80", "Maven", "CVE-2022-25845", 9.8, "CRITICAL", "1.2.83",
         "Fastjson autoType bypass leading to remote code execution."),
        ("commons-text", "1.9", "Maven", "CVE-2022-42889", 9.8, "CRITICAL", "1.10.0",
         "Apache Commons Text variable interpolation RCE (Text4Shell)."),
        ("snakeyaml", "1.32", "Maven", "CVE-2022-1471", 9.8, "CRITICAL", "2.0",
         "SnakeYAML Constructor deserialization arbitrary code execution."),
        ("lodash", "4.17.20", "npm", "CVE-2021-23337", 7.2, "HIGH", "4.17.21",
         "Lodash command injection vulnerability in template function."),
        ("axios", "0.21.1", "npm", "CVE-2021-3749", 7.5, "HIGH", "0.21.2",
         "Axios regular expression denial of service in trim function."),
        ("minimist", "1.2.5", "npm", "CVE-2021-44906", 9.8, "CRITICAL", "1.2.6",
         "Minimist prototype pollution vulnerability."),
        ("express", "4.17.2", "npm", "CVE-2022-24999", 7.5, "HIGH", "4.18.2",
         "Express qs dependency denial of service vulnerability."),
        ("semver", "7.3.5", "npm", "CVE-2022-25883", 7.5, "HIGH", "7.5.2",
         "semver regular expression denial of service (ReDoS)."),
        ("protobufjs", "6.11.2", "npm", "CVE-2022-25878", 7.5, "HIGH", "6.11.3",
         "protobufjs prototype pollution via crafted protobuf definitions."),
        ("tokio", "1.18.0", "crates.io", "CVE-2023-22466", 7.5, "HIGH", "1.18.4",
         "Tokio unsoundness in Windows named pipe handling."),
        ("hyper", "0.14.18", "crates.io", "CVE-2022-24713", 7.5, "HIGH", "0.14.19",
         "Hyper HTTP request smuggling vulnerability."),
        ("requests", "2.30.0", "PyPI", "CVE-2023-32681", 6.1, "MEDIUM", "2.31.0",
         "Requests Proxy-Authorization header leak on cross-origin redirect."),
        ("cryptography", "39.0.0", "PyPI", "CVE-2023-23931", 7.5, "HIGH", "39.0.1",
         "Python cryptography memory corruption via Cipher.update_into."),
        ("pillow", "9.3.0", "PyPI", "CVE-2023-44271", 7.5, "HIGH", "10.0.0",
         "Pillow uncontrolled resource consumption when drawing text."),
    ]

    nodes: List[Tuple[int, str, str, str]] = []
    vulns: List[Tuple] = []
    for idx, (name, ver, eco, cve, cvss, sev, fixed, desc) in enumerate(anchor_specs, start=1):
        nodes.append((idx, name, ver, eco))
        vulns.append((cve, idx, cvss, sev, fixed, desc))

    eco_prefixes = {
        "Maven": ["org-core", "apache-commons", "spring-ext", "netty-mod", "grpc-ext", "biz-sdk", "svc-adapter", "data-client"],
        "npm": ["web-util", "ui-kit", "build-plugin", "node-helper", "babel-ext", "eslint-rule", "ts-codec", "vite-mod"],
        "crates.io": ["rust-async", "serde-ext", "tower-mod", "clap-util", "axum-layer", "tracing-ext", "bytes-pool", "mio-wrap"],
        "PyPI": ["py-client", "ml-helper", "data-pipe", "celery-ext", "pydantic-mod", "fastapi-mw", "urllib-ext", "pytest-plug"],
        "APT": ["lib-sys", "lib-net", "lib-crypto", "lib-xml", "lib-codec", "lib-tls", "lib-util", "lib-ipc"],
    }
    ecos = list(eco_prefixes.keys())
    eco_weights = [0.34, 0.30, 0.14, 0.14, 0.08]

    # Create remaining 882 realistic nodes across 4 tiers:
    # Tier 0: 1..18 (anchors) + 19..120 (base libs)
    # Tier 1: 121..360 (frameworks & SDKs)
    # Tier 2: 361..680 (domain middleware & modules)
    # Tier 3: 681..900 (top-level services & apps)
    seen_name_ver = {(n, v) for _, n, v, _ in nodes}
    for nid in range(19, total_nodes + 1):
        eco = rng.choices(ecos, weights=eco_weights, k=1)[0]
        prefix = rng.choice(eco_prefixes[eco])
        if nid <= 120:
            name = f"{prefix}-base-{nid}"
        elif nid <= 360:
            name = f"{prefix}-sdk-{nid}"
        elif nid <= 680:
            name = f"{prefix}-mod-{nid}"
        else:
            name = f"app-{prefix}-svc-{nid}"
        ver = f"{rng.randint(0, 4)}.{rng.randint(0, 12)}.{rng.randint(0, 9)}"
        while (name, ver) in seen_name_ver:
            ver = f"{rng.randint(0, 4)}.{rng.randint(0, 12)}.{rng.randint(0, 20)}"
        seen_name_ver.add((name, ver))
        nodes.append((nid, name, ver, eco))

    edges_set = set()
    edges: List[Tuple[int, int, str]] = []

    def add_edge(src: int, dst: int, scope: str) -> bool:
        if src == dst or (src, dst) in edges_set:
            return False
        edges_set.add((src, dst))
        edges.append((src, dst, scope))
        return True

    # Ensure every tier-1+ node connects to at least one lower-tier node
    # (creating rich multi-hop propagation trees from anchors 1..18)
    tier0_pool = list(range(1, 121))
    tier1_pool = list(range(121, 361))
    tier2_pool = list(range(361, 681))
    tier3_pool = list(range(681, 901))

    # Give anchor libraries strong fan-in via hubs in tier1
    for nid in tier1_pool:
        anchor = rng.choice(range(1, 19)) if rng.random() < 0.35 else rng.choice(tier0_pool)
        scope = "DEV" if rng.random() < 0.14 else "RUNTIME"
        add_edge(nid, anchor, scope)
        if rng.random() < 0.7:
            dst2 = rng.choice(tier0_pool)
            add_edge(nid, dst2, "DEV" if rng.random() < 0.18 else "RUNTIME")

    for nid in tier2_pool:
        add_edge(nid, rng.choice(tier1_pool), "DEV" if rng.random() < 0.15 else "RUNTIME")
        if rng.random() < 0.65:
            add_edge(nid, rng.choice(tier1_pool), "DEV" if rng.random() < 0.15 else "RUNTIME")
        if rng.random() < 0.25:
            add_edge(nid, rng.choice(tier0_pool), "DEV" if rng.random() < 0.2 else "RUNTIME")

    for nid in tier3_pool:
        add_edge(nid, rng.choice(tier2_pool), "RUNTIME")
        if rng.random() < 0.75:
            add_edge(nid, rng.choice(tier2_pool), "DEV" if rng.random() < 0.15 else "RUNTIME")
        if rng.random() < 0.35:
            add_edge(nid, rng.choice(tier1_pool), "DEV" if rng.random() < 0.2 else "RUNTIME")

    # Fill up to exact target_edges (2,100) with DAG-respecting cross-tier edges
    while len(edges) < target_edges:
        r = rng.random()
        if r < 0.35:
            src = rng.choice(tier1_pool)
            dst = rng.choice(tier0_pool)
        elif r < 0.70:
            src = rng.choice(tier2_pool)
            dst = rng.choice(tier1_pool)
        else:
            src = rng.choice(tier3_pool)
            dst = rng.choice(tier2_pool)
        scope = "DEV" if rng.random() < 0.15 else "RUNTIME"
        add_edge(src, dst, scope)

    out_dir = DATA_DIR / "real_set"
    write_csv(out_dir / "nodes.csv", ["id", "name", "version", "ecosystem"], nodes)
    write_csv(out_dir / "edges.csv", ["src_id", "dst_id", "dep_scope"], edges)
    write_csv(
        out_dir / "vulns.csv",
        ["cve_id", "component_id", "cvss_score", "severity", "fixed_version", "description"],
        vulns,
    )
    return len(nodes), len(edges), len(vulns)


def generate_samples() -> None:
    samples_dir = DATA_DIR / "samples"
    samples_dir.mkdir(parents=True, exist_ok=True)

    # 1. npm package-lock.json (lockfileVersion 3)
    npm_lock = {
        "name": "vulnripple-demo-web",
        "version": "1.2.0",
        "lockfileVersion": 3,
        "requires": True,
        "packages": {
            "": {
                "name": "vulnripple-demo-web",
                "version": "1.2.0",
                "dependencies": {
                    "express": "^4.17.2",
                    "axios": "^0.21.1",
                    "lodash": "^4.17.20",
                    "@acme/auth-client": "1.0.4",
                },
                "devDependencies": {
                    "minimist": "^1.2.5",
                },
            },
            "node_modules/express": {
                "version": "4.17.2",
                "dependencies": {
                    "qs": "6.9.6",
                    "debug": "2.6.9",
                },
            },
            "node_modules/axios": {
                "version": "0.21.1",
                "dependencies": {
                    "follow-redirects": "^1.14.0",
                },
            },
            "node_modules/lodash": {
                "version": "4.17.20",
            },
            "node_modules/@acme/auth-client": {
                "version": "1.0.4",
                "dependencies": {
                    "axios": "^0.21.1",
                    "semver": "^7.3.5",
                },
            },
            "node_modules/@acme/auth-client/node_modules/semver": {
                "version": "7.3.5",
            },
            "node_modules/qs": {
                "version": "6.9.6",
            },
            "node_modules/debug": {
                "version": "2.6.9",
                "dependencies": {
                    "ms": "2.0.0",
                },
            },
            "node_modules/ms": {
                "version": "2.0.0",
            },
            "node_modules/follow-redirects": {
                "version": "1.14.4",
            },
            "node_modules/minimist": {
                "version": "1.2.5",
                "dev": True,
            },
        },
    }
    (samples_dir / "sample-package-lock.json").write_text(
        json.dumps(npm_lock, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )

    # 2. Rust Cargo.lock (version 3)
    cargo_lock = """# This file is automatically @generated by Cargo.
# It is not intended for manual editing.
version = 3

[[package]]
name = "vulnripple-agent"
version = "0.4.0"
dependencies = [
 "axum",
 "hyper 0.14.18",
 "serde",
 "tokio 1.18.0 (registry+https://github.com/rust-lang/crates.io-index)",
]

[[package]]
name = "axum"
version = "0.5.15"
source = "registry+https://github.com/rust-lang/crates.io-index"
dependencies = [
 "hyper 0.14.18",
 "tokio 1.18.0",
]

[[package]]
name = "hyper"
version = "0.14.18"
source = "registry+https://github.com/rust-lang/crates.io-index"
dependencies = [
 "bytes",
 "tokio 1.18.0",
]

[[package]]
name = "tokio"
version = "1.18.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
dependencies = [
 "bytes",
]

[[package]]
name = "serde"
version = "1.0.147"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "bytes"
version = "1.2.1"
source = "registry+https://github.com/rust-lang/crates.io-index"
"""
    (samples_dir / "sample-Cargo.lock").write_text(cargo_lock, encoding="utf-8")

    # 3. CycloneDX 1.5 JSON BOM
    cdx_bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "bom-ref": "pkg:maven/com.example/payment-platform@2.1.0",
                "name": "payment-platform",
                "version": "2.1.0",
                "purl": "pkg:maven/com.example/payment-platform@2.1.0",
            }
        },
        "components": [
            {
                "type": "library",
                "bom-ref": "pkg:maven/com.example/auth-sdk@2.0.0",
                "name": "auth-sdk",
                "version": "2.0.0",
                "purl": "pkg:maven/com.example/auth-sdk@2.0.0",
            },
            {
                "type": "library",
                "bom-ref": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
                "name": "log4j-core",
                "version": "2.14.1",
                "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
            },
            {
                "type": "library",
                "bom-ref": "pkg:npm/axios@0.21.1",
                "name": "axios",
                "version": "0.21.1",
                "purl": "pkg:npm/axios@0.21.1",
            },
            {
                "type": "library",
                "bom-ref": "pkg:cargo/hyper@0.14.18",
                "name": "hyper",
                "version": "0.14.18",
                "purl": "pkg:cargo/hyper@0.14.18",
            },
            {
                "type": "library",
                "bom-ref": "pkg:pypi/requests@2.30.0",
                "name": "requests",
                "version": "2.30.0",
                "purl": "pkg:pypi/requests@2.30.0",
            },
        ],
        "dependencies": [
            {
                "ref": "pkg:maven/com.example/payment-platform@2.1.0",
                "dependsOn": [
                    "pkg:maven/com.example/auth-sdk@2.0.0",
                    "pkg:npm/axios@0.21.1",
                    "pkg:cargo/hyper@0.14.18",
                    "pkg:pypi/requests@2.30.0",
                ],
            },
            {
                "ref": "pkg:maven/com.example/auth-sdk@2.0.0",
                "dependsOn": [
                    "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
                ],
            },
        ],
        "vulnerabilities": [
            {
                "id": "CVE-2021-44228",
                "description": "Apache Log4j2 JNDI lookup remote code execution vulnerability.",
                "ratings": [
                    {
                        "score": 10.0,
                        "severity": "critical",
                    }
                ],
                "affects": [
                    {
                        "ref": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
                        "versions": [
                            {
                                "version": "2.14.1",
                                "status": "affected",
                            }
                        ],
                    }
                ],
            }
        ],
    }
    (samples_dir / "sample-bom.cdx.json").write_text(
        json.dumps(cdx_bom, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )


def main() -> None:
    d_n, d_e, d_v = generate_demo_set()
    r_n, r_e, r_v = generate_real_set()
    generate_samples()
    print(f"demo_set: {d_n} nodes, {d_e} edges, {d_v} vulns")
    print(f"real_set: {r_n} nodes, {r_e} edges, {r_v} vulns")
    print("samples: sample-package-lock.json, sample-Cargo.lock, sample-bom.cdx.json")


if __name__ == "__main__":
    main()
