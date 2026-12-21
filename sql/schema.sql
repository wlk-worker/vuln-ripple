-- VulnRipple MySQL 3NF Schema (6 core tables)
-- Character set: utf8mb4

CREATE DATABASE IF NOT EXISTS ssc_vuln_platform
    CHARACTER SET utf8mb4
    COLLATE utf8mb4_unicode_ci;

USE ssc_vuln_platform;
SET NAMES utf8mb4;

-- 1. users (RBAC accounts)
CREATE TABLE IF NOT EXISTS users (
    id INT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(64) NOT NULL UNIQUE,
    password_hash VARCHAR(128) NOT NULL,
    role ENUM('ADMIN', 'ANALYST') NOT NULL DEFAULT 'ANALYST',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 2. projects (multi-project workspace metadata)
CREATE TABLE IF NOT EXISTS projects (
    id INT AUTO_INCREMENT PRIMARY KEY,
    project_key VARCHAR(64) NOT NULL UNIQUE,
    name VARCHAR(128) NOT NULL,
    source_type ENUM('CSV', 'NPM_LOCK', 'CARGO_LOCK', 'CYCLONEDX', 'MANUAL') NOT NULL DEFAULT 'CSV',
    description VARCHAR(255) DEFAULT '',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 3. components (graph vertices)
CREATE TABLE IF NOT EXISTS components (
    id INT AUTO_INCREMENT PRIMARY KEY,
    project_id INT NOT NULL,
    name VARCHAR(128) NOT NULL,
    version VARCHAR(64) NOT NULL,
    ecosystem VARCHAR(32) NOT NULL DEFAULT 'Maven',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY uk_proj_pkg_ver (project_id, name, version),
    CONSTRAINT fk_components_project
        FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 4. dependencies (directed edges: src_id depends on dst_id)
CREATE TABLE IF NOT EXISTS dependencies (
    id INT AUTO_INCREMENT PRIMARY KEY,
    project_id INT NOT NULL,
    src_id INT NOT NULL,
    dst_id INT NOT NULL,
    dep_scope ENUM('RUNTIME', 'DEV') NOT NULL DEFAULT 'RUNTIME',
    UNIQUE KEY uk_proj_edge (project_id, src_id, dst_id),
    CONSTRAINT fk_dependencies_project
        FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE,
    CONSTRAINT fk_dependencies_src
        FOREIGN KEY (src_id) REFERENCES components(id) ON DELETE CASCADE,
    CONSTRAINT fk_dependencies_dst
        FOREIGN KEY (dst_id) REFERENCES components(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 5. vulnerabilities (CVEs / GHSAs attached to components)
CREATE TABLE IF NOT EXISTS vulnerabilities (
    id INT AUTO_INCREMENT PRIMARY KEY,
    project_id INT NOT NULL,
    cve_id VARCHAR(64) NOT NULL,
    component_id INT NOT NULL,
    cvss_score DECIMAL(3,1) NOT NULL DEFAULT 0.0,
    severity ENUM('LOW', 'MEDIUM', 'HIGH', 'CRITICAL') NOT NULL DEFAULT 'MEDIUM',
    fixed_version VARCHAR(64) NOT NULL DEFAULT '',
    description TEXT,
    UNIQUE KEY uk_comp_cve (component_id, cve_id),
    CONSTRAINT fk_vulns_project
        FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE,
    CONSTRAINT fk_vulns_component
        FOREIGN KEY (component_id) REFERENCES components(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 6. scan_records (propagation trace audit logs)
CREATE TABLE IF NOT EXISTS scan_records (
    id INT AUTO_INCREMENT PRIMARY KEY,
    project_id INT NOT NULL,
    query_type ENUM('cve', 'component') NOT NULL,
    query_target VARCHAR(128) NOT NULL,
    prune_dev TINYINT(1) NOT NULL DEFAULT 1,
    direct_cnt INT NOT NULL,
    trans_cnt INT NOT NULL,
    pruned_cnt INT NOT NULL DEFAULT 0,
    max_depth INT NOT NULL,
    vpss_score DECIMAL(4,2) NOT NULL,
    operator_id INT NOT NULL,
    scan_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_scans_project
        FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE,
    CONSTRAINT fk_scans_operator
        FOREIGN KEY (operator_id) REFERENCES users(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Seed default RBAC users (salted SHA-256: salt$sha256(salt + ":" + plain))
INSERT IGNORE INTO users (username, password_hash, role) VALUES
    ('admin', 'vrsalt$af6c8cfb878dbe0809e9e22d00e530f1536c9a9d5c7cb8073f5162bd21ba1002', 'ADMIN'),
    ('analyst', 'vrsalt$fed02b5619791f6e45a0f17e5e49d2af476c8819a872eb90c12d0c0f58488644', 'ANALYST');
