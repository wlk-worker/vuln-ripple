# VulnRipple：基于有向图与逆向 BFS 的软件供应链漏洞传播分析平台设计规范

## 1. 项目定位与目标

**VulnRipple** 是一个面向真实工程研发场景的轻量级软件成分分析（SCA）与供应链漏洞传播可视化分析平台，同时完整覆盖网络空间安全专业《数据结构课程设计》与《数据库系统》课程考核要求。

### 1.1 核心价值（研发优先，兼顾课设）
- **真实工程可用**：原生支持上传并解析真实项目依赖锁文件与标准 SBOM（`package-lock.json`、`Cargo.lock`、`CycloneDX JSON` 及标准三表 CSV），并通过在线 **OSV.dev** 批量接口自动匹配真实 CVE/GHSA 漏洞、CVSS 评分与建议修复版本（`fixed_version`），持久化缓存至 MySQL，离线环境下亦可独立运行分析。
- **去玩具化设计**：移除纯演示性质的“模拟止血（`blocked_ids`）”假开关，聚焦真实供应链应急响应闭环：**资产导入 -> 漏洞情报同步 -> 多源逆向 BFS 波及追踪 -> 生产/开发依赖（RUNTIME/DEV）可达性剪枝 -> 最短暴露链还原 -> VPSS 动态传播影响评分 -> Kahn 自底向上拓扑修复规划（含循环依赖精准剥离） -> Top-K 高危传播枢纽识别**。
- **核心数据结构手写且清晰可讲**：C/C++ 内存图引擎（`graph_engine.h/.cpp`）严格手写链地址法哈希表（DJB2）、正/逆双索引邻接表、循环队列、多源逆向 BFS、Kahn 拓扑排序与双向度数剥离环路定位、快速排序及 1k~50k 节点时空复杂度基准测试，代码结构直观、注释详尽，核心图算法内部不使用 `std::unordered_map`、`std::queue`、`std::vector` 邻接表黑盒替代。

### 1.2 非目标与反目标（Non-Goals & Anti-Goals）
- **不做控制台交互交付**：所有项目导入、漏洞同步、图谱分析、资产 CRUD 与性能压测均通过 Web 界面完成。
- **不做虚假“模拟修复开关”**：Top-K 枢纽用于客观评估中间组件的下游扇出风险与修复优先级，不提供前端假装修复变绿的玩具开关。
- **不依赖外网 CDN 或运行时 Python 环境**：前端 `Vue 3`、`force-graph`、`ECharts` 全部内置于 `frontend/vendor/` 由 C++ 后端本地静态托管；锁文件解析与 OSV HTTPS 请求由 C++ 后端一体化完成（基于 `nlohmann/json` 与 Windows 原生 `WinHTTP`）。

---

## 2. 技术栈与运行环境约束

| 层级 | 技术方案 | 约束与说明 |
| :--- | :--- | :--- |
| **编译环境** | Visual Studio (MSVC x64, C++17) + 内置 CMake | 开启 `/utf-8` 编译选项；提供 `build_and_run.bat` 一键编译、自动拷贝 `libmysql.dll` 并启动服务 |
| **HTTP 与 JSON** | `cpp-httplib` + `nlohmann/json` | 单头文件置于 `backend/third_party/`，零重型框架依赖 |
| **联网漏洞同步** | Windows 原生 `WinHTTP` (`winhttp.lib`) | 直接发起 HTTPS `POST https://api.osv.dev/v1/querybatch`，无需额外安装 OpenSSL |
| **关系型数据库** | 纯 **MySQL** 模式（本机 MySQL Server 9.6 `libmysql` C API） | 外置 `config.json` 配置连接参数；启动自动建库建表，首次空库自动导入内置 `demo` 与 `real` 项目集 |
| **前端交互与可视化** | HTML5 + CSS3 + 本地托管 `Vue 3` + `force-graph` + `ECharts` | 类 Obsidian 白色极简浅色主题，支持 2,000+ 节点流畅渲染、聚光灯压暗、红色粒子流、LOD 标签缩放与白底高清导出 |

---

## 3. 数据库设计（MySQL 第三范式 6 张核心表）

数据库名默认 `ssc_vuln_platform`（字符集 `utf8mb4`），连接建立后固定执行 `SET NAMES utf8mb4`。

1. **`users`（用户与 RBAC 权限表）**
   - `id INT AUTO_INCREMENT PRIMARY KEY`
   - `username VARCHAR(64) NOT NULL UNIQUE`
   - `password_hash VARCHAR(128) NOT NULL`（SHA-256 加盐摘要，格式 `salt$hex_digest`）
   - `role ENUM('ADMIN', 'ANALYST') NOT NULL DEFAULT 'ANALYST'`
   - `created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP`
   - 预置账号：`admin / admin123`（`ADMIN`）、`analyst / 123456`（`ANALYST`）。

2. **`projects`（多项目工作区元数据表）**
   - `id INT AUTO_INCREMENT PRIMARY KEY`
   - `project_key VARCHAR(64) NOT NULL UNIQUE`（如 `demo`、`real` 或用户导入项目标识）
   - `name VARCHAR(128) NOT NULL`
   - `source_type ENUM('CSV', 'NPM_LOCK', 'CARGO_LOCK', 'CYCLONEDX', 'MANUAL') NOT NULL DEFAULT 'CSV'`
   - `description VARCHAR(255) DEFAULT ''`
   - `created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP`

3. **`components`（组件资产表 / 图顶点）**
   - `id INT AUTO_INCREMENT PRIMARY KEY`
   - `project_id INT NOT NULL`（外键关联 `projects(id) ON DELETE CASCADE`）
   - `name VARCHAR(128) NOT NULL`
   - `version VARCHAR(64) NOT NULL`
   - `ecosystem VARCHAR(32) NOT NULL DEFAULT 'Maven'`（`Maven` / `npm` / `crates.io` / `PyPI` / `APT` 等，与 OSV 生态名对齐）
   - `created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP`
   - `UNIQUE KEY uk_proj_pkg_ver (project_id, name, version)`

4. **`dependencies`（有向依赖边表：`src_id` 依赖 `dst_id`）**
   - `id INT AUTO_INCREMENT PRIMARY KEY`
   - `project_id INT NOT NULL`（外键关联 `projects(id) ON DELETE CASCADE`）
   - `src_id INT NOT NULL`（外键关联 `components(id) ON DELETE CASCADE`）
   - `dst_id INT NOT NULL`（外键关联 `components(id) ON DELETE CASCADE`）
   - `dep_scope ENUM('RUNTIME', 'DEV') NOT NULL DEFAULT 'RUNTIME'`
   - `UNIQUE KEY uk_proj_edge (project_id, src_id, dst_id)`

5. **`vulnerabilities`（组件关联漏洞情报表）**
   - `id INT AUTO_INCREMENT PRIMARY KEY`
   - `project_id INT NOT NULL`（外键关联 `projects(id) ON DELETE CASCADE`）
   - `cve_id VARCHAR(64) NOT NULL`（支持 `CVE-*` 与 `GHSA-*` / `RUSTSEC-*`）
   - `component_id INT NOT NULL`（外键关联 `components(id) ON DELETE CASCADE`）
   - `cvss_score DECIMAL(3,1) NOT NULL DEFAULT 0.0`
   - `severity ENUM('LOW', 'MEDIUM', 'HIGH', 'CRITICAL') NOT NULL DEFAULT 'MEDIUM'`
   - `fixed_version VARCHAR(64) NOT NULL DEFAULT ''`（建议升级的安全版本号）
   - `description TEXT`
   - `UNIQUE KEY uk_comp_cve (component_id, cve_id)`

6. **`scan_records`（历史传播追踪审计表）**
   - `id INT AUTO_INCREMENT PRIMARY KEY`
   - `project_id INT NOT NULL`（外键关联 `projects(id) ON DELETE CASCADE`）
   - `query_type ENUM('cve', 'component') NOT NULL`
   - `query_target VARCHAR(128) NOT NULL`
   - `prune_dev TINYINT(1) NOT NULL DEFAULT 1`
   - `direct_cnt INT NOT NULL`
   - `trans_cnt INT NOT NULL`
   - `pruned_cnt INT NOT NULL DEFAULT 0`
   - `max_depth INT NOT NULL`
   - `vpss_score DECIMAL(4,2) NOT NULL`
   - `operator_id INT NOT NULL`（外键关联 `users(id)`）
   - `scan_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP`

---

## 4. 核心图计算引擎设计（`graph_engine.h/.cpp`）

### 4.1 手写核心数据结构
- `EdgeNode`：单向链表边节点（`target_idx`、`edge_db_id`、`is_runtime`、`next`）。
- `VulnNode`：组件挂载漏洞链表节点（`cve_id`、`cvss_score`、`severity`、`fixed_version`、`next`）。
- `ComponentVertex`：顶点结构体（`db_id`、`graph_idx`、`name`、`version`、`ecosystem`、`in_degree`[逆边数/被依赖次数]、`out_degree`[正边数/依赖外部库数]、`vuln_head`、`dep_head`[正向邻接表 A->B]、`rev_head`[逆向邻接表 B->A]）。
- `HashEntry`：链地址法哈希节点（`HASH_BUCKETS = 10007`），分别建立 `"name@version" -> graph_idx` 与 `db_id -> graph_idx` 双哈希索引，记录 `collision_count` 与最大链长用于监控。
- `IntQueue`：动态数组实现的循环队列（`enqueue`、`dequeue`、`is_empty`），供逆向 BFS 与 Kahn 拓扑排序复用。
- `DependencyGraph`：单个项目对应的内存有向图实例，提供完整的构造、扩容、边去重插入与析构释放函数（确保零内存泄漏）。

### 4.2 六大核心算法规范
1. **DJB2 哈希映射与链地址冲突统计**：实现 `djb2_hash(const char* str)`，头插法写入桶链表，统计总插入数、冲突次数与非空桶平均链长。
2. **多源逆向 BFS 波及追踪、双路径严谨 DEV 剪枝与最短路径还原**：
   - 支持按 `CVE 编号`（查出该 CVE 关联的全部受影响组件作为多源起点 `dist = 0`）或按 `name@version`（单源起点 `dist = 0`）发起逆向遍历。
   - **严谨剪枝统计口径**：
     - 先在 `prune_dev = false` 下执行一次基准逆向 BFS 得到全量可达受害节点集合 $V_{\text{all}}$（仅计 `dist >= 1`）。
     - 若用户请求 `prune_dev = true`，再执行仅走 `is_runtime == 1` 逆边的生产可达 BFS 得到 $V_{\text{prod}}$（仅计 `dist >= 1`）。
     - **净消除误报组件数**定义为 `pruned_cnt = |V_all| - |V_prod|`（当某组件同时存在 `DEV` 路径和 `RUNTIME` 路径时，它仍在 $V_{\text{prod}}$ 中，不会被误算进已消除误报；当 `prune_dev = false` 时 `pruned_cnt = 0`）。
     - 图谱边染色：从已受影响节点（`dist >= 0`）出发的所有 `is_runtime == 0` 逆边，在开启剪枝时标记 `is_pruned = true`（前端画浅灰虚线）。
   - **最短暴露链还原**：利用 BFS 记录的 `parent[v]` 前驱数组，对任意受影响节点 `target` 逆向回溯至 `dist == 0` 漏洞源，输出有序路径链。
3. **VPSS 动态传播影响评分（严格沿用原公式）**：
   - 设 $N_{\text{direct}}$ 为 `dist == 1` 节点数，$N_{\text{trans}}$ 为 `dist > 1` 节点数，$N_{\text{total}}$ 为当前项目图总顶点数（$N_{\text{total}} > 0$），$L_{\max}$ 为最大传播跳数，$L_{\text{avg}}$ 为所有 `dist >= 1` 受影响节点的平均跳数（无受害节点时 `VPSS = 0.0`）。
   - 固定参数：$\gamma = 50.0, w_1 = 1.0, w_2 = 0.6, L_{\text{norm}} = 10.0, k = 2.0$：
     $$PBF = \ln\left(1 + \gamma \cdot \frac{w_1 N_{\text{direct}} + w_2 N_{\text{trans}}}{N_{\text{total}}}\right)$$
     $$PDF = 1 + \frac{L_{\max} + L_{\text{avg}}}{2 \cdot L_{\text{norm}}}$$
     $$VPSS = 10 \times \left(1 - e^{-\frac{PBF \cdot PDF}{k}}\right)$$
4. **Kahn 自底向上拓扑修复规划 + 双向度数剥离精准环路处理**：
   - 抽取当前受影响子图（所有 `dist >= 0` 顶点；若 `prune_dev = true` 仅保留子图内 `RUNTIME` 边）。
   - **第一阶段（正向 Kahn 分层升级）**：统计子图内各节点对子图内底层节点的依赖数 `sub_out_degree[v]`，将 `sub_out_degree == 0` 的节点按层（Wave/Step）出队生成自底向上升级批次，并附带各节点关联漏洞的 `fixed_version` 升级建议。
   - **第二阶段（队列提前排空时的精准环路剥离与续排）**：
     - 若出队数小于子图节点总数，说明剩余未出队集合 $R$ 中存在循环依赖（`has_cycle = true`）。
     - 在剩余子图 $R$ 上统计**被 $R$ 内其他节点依赖的次数** `rem_in_degree[v]`，使用同一个 `IntQueue` 剥离所有 `rem_in_degree == 0` 的下游无辜节点（这些节点只是挂在环路的上方，自身不在环内）。两端剥离后仍残留的节点才是**真正的环内节点 `cycle_nodes`**！
     - 为保证完整输出上层组件的修复步骤：在每轮卡死时，从当前未排出的真环节点中选出 BFS `depth` 最小的一组关联环节点作为单个“需协同升级环路批次（`is_cycle_group = true`）”，将其标记已排并递减其上游节点的 `sub_out_degree`，使后续正常业务节点（如顶层网关）继续按 Kahn 队列完成分层输出。
5. **Top-K 高危传播枢纽识别（手写快速排序）**：
   - 对受影响子图内所有中间层组件（`dist >= 1`），通过一次局部逆向遍历统计其下游可达受害组件数 `downstream_cnt`（排除自身）。
   - 采用手写原地**快速排序（Quicksort）**按 `downstream_cnt` 降序（并列时按 `depth` 升序）排列，输出 `downstream_cnt > 0` 的 Top-K（默认 $K = 10$）高危传播枢纽清单及波及占比 `impact_share_pct = downstream_cnt / (direct_cnt + trans_cnt) * 100%`。
6. **数据结构性能基准实验室（Benchmark）**：
   - 在内存中动态构造 $V \in \{1000, 5000, 10000, 20000, 50000\}$（边数约 $4V$）的幂律分布合成 DAG：
     - **内存对比**：统计双索引邻接表 + 哈希表实际分配字节数 vs. 稠密邻接矩阵字节数（$V^2 \times 1\text{ byte}$，$V \ge 20000$ 按精确公式计算避免无谓申请数百 MB 连续块触发波动）。
     - **耗时对比**：对比“仅用正向邻接表多轮全图扫描反向找上游”与“逆向邻接表 BFS 一次追踪”的微秒级实测耗时（`std::chrono::high_resolution_clock`）。

---

## 5. SBOM 锁文件解析与 OSV 情报同步设计

### 5.1 多格式解析器（`sbom_parser.h/.cpp`）
统一输出 `ParsedSBOM { vector<ParsedComp> comps; vector<ParsedEdge> edges; vector<ParsedVuln> vulns; }`：
- **`package-lock.json`（npm lockfileVersion 2 & 3）**：
  - 解析 `packages` 对象：根项 `""` 作为顶层应用节点（如 `project-root@1.0.0`），其余 `"node_modules/..."` 提取真实包名（支持 `@scope/pkg` 作用域包）与版本；`dependencies` / `optionalDependencies` 记为 `RUNTIME` 边，根项与子包中的 `devDependencies`（或仅标记 `"dev": true` 路径下的依赖）根据包属性正确映射 `RUNTIME` / `DEV`；优先匹配嵌套路径 `node_modules/A/node_modules/B`，找不到再回退至顶层提升路径 `node_modules/B`。
  - 兼容 npm v1 `dependencies` 递归树结构。
- **`Cargo.lock`（Rust v3/v4）**：
  - 按行解析 `[[package]]` 块中的 `name`、`version` 与 `dependencies = [...]` 数组（支持 `"pkg"`、`"pkg 1.2.3"`、`"pkg 1.2.3 (registry+...)"` 三种条目格式，精准消解同名多版本包），默认生态记为 `crates.io`，边类型 `RUNTIME`。
- **`CycloneDX JSON`（`bomFormat: "CycloneDX"` 1.4/1.5/1.6）**：
  - 解析 `metadata.component` 与 `components[]`（记录 `bom-ref` / `purl`、包名、版本及从 `purl` 推断的生态 `pkg:npm/...` -> `npm`、`pkg:maven/...` -> `Maven`、`pkg:cargo/...` -> `crates.io`、`pkg:pypi/...` -> `PyPI`）；解析 `dependencies[]` 中的 `ref` 与 `dependsOn[]` 构建有向边，同时兼容导入 CycloneDX 内嵌的 `vulnerabilities[]`。
- **标准三表 CSV（`nodes.csv` + `edges.csv` + `vulns.csv`）**：完全兼容原文档第 7.1 节定义。

### 5.2 OSV.dev 批量漏洞匹配器（`osv_client.h/.cpp`）
- 按每批最多 500 个组件切分请求，通过 Windows `WinHTTP` 调用 `POST https://api.osv.dev/v1/querybatch`，请求体包含 `{ "queries": [{ "package": { "name": "...", "ecosystem": "..." }, "version": "..." }] }`。
- 对命中漏洞的条目，通过 `GET https://api.osv.dev/v1/vulns/{id}`（带进程内内存缓存避免同批次重复拉取同一漏洞详情）提取：
  - 优先选取 `aliases` 中的 `CVE-*` 编号（无 CVE 别名则保留原始 `GHSA-*` / `RUSTSEC-*` ID）；
  - 解析数值 CVSS 分数或从 CVSS v3/v4 向量 / `database_specific.severity`（兼容 `MODERATE` 映射为 `MEDIUM`）折算 `cvss_score` 与 `LOW/MEDIUM/HIGH/CRITICAL`；
  - 遍历 `affected[].ranges[].events[]` 提取针对当前包生态的推荐修复版本 `fixed_version`；
  - 使用 `INSERT ... ON DUPLICATE KEY UPDATE` 幂等写入 MySQL `vulnerabilities` 表并刷新对应项目的内存有向图。

---

## 6. RESTful API 接口规范

统一响应格式：`{ "code": 200, "msg": "ok", "data": ... }`；非公开接口通过请求头 `Authorization: Bearer <token>` 校验会话，写接口校验 `role == "ADMIN"`。

| 模块 | 方法与路径 | 权限 | 功能说明 |
| :--- | :--- | :--- | :--- |
| **认证** | `POST /api/auth/login` | 公开 | 校验账号密码，返回 `{ token, username, role }` |
| **认证** | `GET /api/auth/me` | 登录 | 返回当前登录用户信息 |
| **项目** | `GET /api/projects` | 登录 | 获取所有项目列表及各自组件数、依赖边数、漏洞数与哈希冲突统计 |
| **项目** | `POST /api/projects/import` | `ADMIN` | 导入新项目或覆盖现有项目（支持上传 `package-lock.json` / `Cargo.lock` / `CycloneDX JSON` 或三表 CSV） |
| **项目** | `DELETE /api/projects/:key` | `ADMIN` | 级联删除指定项目（内置 `demo` 可重置不可误删空）并释放对应内存图 |
| **OSV 同步** | `POST /api/projects/:key/sync-osv` | `ADMIN` | 对指定项目所有组件发起 OSV.dev 在线批量漏洞匹配并入库刷新内存图 |
| **资产** | `GET /api/components` | 登录 | `?project=demo&q=&page=1&size=20` 分页查询组件、入度/出度与挂载漏洞 |
| **资产** | `POST /api/components` | `ADMIN` | 手动新增组件并同步内存图 |
| **资产** | `DELETE /api/components/:id` | `ADMIN` | 级联删除组件并重建该项目内存图 |
| **依赖边** | `GET /api/dependencies` | 登录 | `?project=demo&q=&page=1&size=20` 分页查询组件间有向依赖边（`RUNTIME`/`DEV`） |
| **依赖边** | `POST /api/dependencies` | `ADMIN` | 手动新增有向依赖边并同步内存图 |
| **依赖边** | `DELETE /api/dependencies/:id` | `ADMIN` | 删除指定依赖边并重建该项目内存图 |
| **漏洞** | `GET /api/vulnerabilities` | 登录 | `?project=demo&q=` 查询该项目下的漏洞列表（供搜索联想与漏洞表管理） |
| **漏洞** | `POST /api/vulnerabilities` | `ADMIN` | 手动录入漏洞（含 `fixed_version`）并同步内存图 |
| **漏洞** | `DELETE /api/vulnerabilities/:id` | `ADMIN` | 删除指定漏洞记录并同步内存图 |
| **全局图谱** | `GET /api/graph/global` | 登录 | `?project=demo` 返回全量节点、有向边及图引擎哈希统计指标 |
| **核心分析** | `POST /api/analyze/propagate` | 登录 | `{ project, query_type, query_value, prune_dev }` 执行逆向 BFS、剪枝对比、VPSS、Kahn 修复规划与 Top-K 枢纽排序，写入 `scan_records` |
| **最短路径** | `GET /api/analyze/path` | 登录 | `?project=demo&scan_id=15&target_id=205`（兼容基于最近一次扫描上下文）还原漏洞源到目标节点的最短暴露链 |
| **导出报告** | `GET /api/analyze/export` | 登录 | `?scan_id=15` 导出本次扫描受影响组件、跳数、最短暴露链及建议升级版本的 UTF-8 BOM CSV 报告 |
| **历史审计** | `GET /api/scans` | 登录 | `?project=demo` 查询历史扫描记录（`ADMIN` 查看全部，`ANALYST` 查看本人记录） |
| **性能实验** | `POST /api/benchmark/run` | 登录 | `{ scales: [1000, 5000, 10000, 20000, 50000] }` 执行邻接矩阵 vs 双索引邻接表内存与耗时基准测试 |

---

## 7. 前端可视化与四大核心页面规范（类 Obsidian 白色极简风）

- **色彩体系**：主背景 `#f8fafc`，卡片/画布纯白 `#ffffff`（画布叠加 `#e2e8f0` 极淡点阵背景），细边框 `#e2e8f0`，主文字 `#1e293b`，主强调色 `#2563eb`；图谱节点配色：安全节点 `#cbd5e1`、漏洞源（`depth=0`）深红 `#dc2626`、1 跳直接受影响亮橙 `#ea580c`、2 跳及以上间接受影响琥珀金 `#d97706`、被剪枝 `DEV` 边 `#94a3b8` 虚线。
- **四大视图**：
  1. **漏洞传播图谱页**：顶部项目选择器 + CVE/组件双模式联想搜索 + “开始追踪”按钮；5 张核心指标卡（直接受影响、间接受影响、剪枝消除误报组件数、最大传播深度、VPSS 动态评分）；中央 `force-graph` 白底画布（节点面积按 $\sqrt{\text{in\_degree}+1}$ 缩放、悬停/点击聚光灯压暗无关节点至 `0.15`、最短暴露链深红粗线 + 4 粒子定向流动、`globalScale < 1.5` LOD 智能隐藏普通节点文字）；右上角毛玻璃浮动面板（`仅生产依赖 DEV 剪枝`开关、`仅看受影响子图`开关、`传播深度 1~N 跳`滑块、`导出整改报告 CSV`按钮）；右侧点击滑出“最短暴露路径详情抽屉”。
  2. **拓扑修复规划与关键枢纽页**：左侧展示 Kahn 自底向上分步升级时间轴（显示每一步需升级的组件、当前版本 -> `fixed_version` 建议安全版本；若存在循环依赖，顶部展示浅红告警横幅精确列出真环节点，并在时间轴中标注“环路协同升级批次”）；右侧使用 ECharts 浅色主题绘制 Top-K 高危传播枢纽横向柱状图（展示各中间枢纽的下游波及规模与占比，支持点击定位到图谱对应节点）。
  3. **多项目 SBOM 资产与情报管理页**：包含 4 个管理子面板——**项目管理与锁文件导入**（拖拽上传 `package-lock.json` / `Cargo.lock` / `CycloneDX JSON` / `CSV`，以及“一键同步 OSV.dev 真实漏洞”按钮）、**组件资产管理**、**有向依赖边管理**、**漏洞情报与历史审计日志**。`ANALYST` 角色自动隐藏写操作按钮。
  4. **图引擎性能基准实验室**：顶部实时展示当前项目内存图哈希表桶数、冲突次数与平均链长；下方支持勾选 1k~50k 节点规模一键运行 C++ 内存基准压测，并排渲染 ECharts **内存占用对比图**与**追踪耗时对比折线图**，支持一键下载白底高清 PNG 图表。
