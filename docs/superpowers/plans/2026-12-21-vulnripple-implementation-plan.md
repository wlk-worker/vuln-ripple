# VulnRipple 软件供应链漏洞传播可视化分析平台 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 构建一个基于 C/C++ 手写有向图引擎、MySQL 第三范式持久化与类 Obsidian 白色极简前端的软件供应链漏洞传播追踪、真实锁文件/SBOM 解析、OSV 在线漏洞匹配与拓扑修复规划平台。

**Architecture:** 后端采用 C++17 单体服务（`cpp-httplib` + `nlohmann/json` + Windows `WinHTTP` + MySQL `libmysql` C API），将手写数据结构核心（哈希表、正/逆双邻接表、循环队列、多源逆向 BFS、VPSS、Kahn 双向剥离环路修复规划、快排 Top-K 枢纽、1k~50k 基准压测）严格隔离在 `graph_engine.h/.cpp` 中；资产与历史审计持久化在 MySQL 的 6 张关系表中，并在内存维护按项目隔离的有向图实例。前端采用本地静态托管的 `Vue 3` + `force-graph` + `ECharts` 实现离线秒开的四大业务视图。

**Tech Stack:** C++17 (MSVC x64, CMake), MySQL Server 9.6 C API (`libmysql`), `cpp-httplib`, `nlohmann/json`, Windows `WinHTTP`, Python 3 (内置数据集生成脚本), HTML5/CSS3, Vue 3, `force-graph` (Canvas), ECharts 5.

**Spec:** `docs/superpowers/specs/2026-12-21-vulnripple-design.md`

## Global Constraints

- **严禁控制台交付**：所有项目导入、OSV 漏洞同步、传播追踪、资产 CRUD 与性能压测均通过 Web 界面交互完成。
- **核心数据结构手写且独立隔离**：`backend/src/graph_engine.h` 与 `backend/src/graph_engine.cpp` 内部核心结构（链地址法哈希表 `HASH_BUCKETS = 10007`、正/逆邻接表、循环队列、多源逆向 BFS、Kahn 拓扑排序与双向度数剥离、快速排序）必须采用清晰易讲的 C 风格结构体与指针手写，禁止使用 `std::unordered_map`、`std::queue`、`std::vector` 邻接表黑盒替代，且必须释放全部动态内存。
- **纯 MySQL 持久化**：严格使用本机 `C:\Program Files\MySQL\MySQL Server 9.6` 的 `mysql.h` 与 `libmysql.lib/.dll` 连接 MySQL，不引入 SQLite3；连接参数由根目录 `config.json` 配置，连接后强制 `SET NAMES utf8mb4`。
- **去玩具化设计**：不实现任何“模拟止血 (`blocked_ids`)”假开关；VPSS 严格采用规范第 4.2 节的 `PBF` / `PDF` 原公式（$\gamma = 50.0, w_1 = 1.0, w_2 = 0.6, L_{\text{norm}} = 10.0, k = 2.0$）。
- **Windows MSVC UTF-8 与离线前端约束**：所有 C++ 目标统一开启 MSVC `/utf-8` 编译标志；`Vue 3`、`force-graph`、`ECharts` 静态文件内置于 `frontend/vendor/` 由后端直接托管，不依赖公网 CDN。

## Review Focus

1. **双路径（RUNTIME + DEV）并存时的剪枝误报计数**：当组件 `X` 同时通过 1 跳 `DEV` 边和 2 跳纯 `RUNTIME` 路径依赖漏洞源 `S` 时，开启 `prune_dev = true` 后 `X` 仍应以 `depth = 2` 判定为受影响，不得计入 `pruned_cnt`（`pruned_cnt = |V_all| - |V_prod|`），但该条 `DEV` 边仍须标记 `is_pruned = true`。（由 Task 2 `test_dual_path_dev_pruning` 覆盖）
2. **局部循环依赖上方的无辜业务组件误判与断链**：当漏洞源感染 `A`、`A <-> B` 互为循环依赖、而顶层网关 `G` 正常依赖 `B` 时，Kahn 修复规划必须仅将 `A, B` 列入 `cycle_nodes`（不得将 `G` 误判为环内节点），且在输出 `[A, B]` 协同升级批次后继续输出 `G` 的升级步骤。（由 Task 2 `test_kahn_cycle_isolates_true_cycle_and_continues` 覆盖）
3. **npm `package-lock.json` v2/v3 作用域包与嵌套 `node_modules` 版本消解**：面对 `"node_modules/@babel/core"` 及嵌套同名多版本 `"node_modules/a/node_modules/semver"` 时，解析器须优先绑定最近上层 `node_modules` 下的子依赖版本再回退顶层提升包，并正确区分 `DEV` 与 `RUNTIME` 边。（由 Task 3 `test_parse_npm_lock_v3_scoped_and_nested` 覆盖）
4. **OSV.dev 漏洞详情缺失浮点 CVSS 分数或缺失 `fixed` 版本**：真实 OSV 记录常仅提供 CVSS v3 向量串、`database_specific.severity: "MODERATE"` 或无修复版本的开区间，解析器必须安全折算 `0.0~10.0` 分值并将 `"MODERATE"` 归一化为 MySQL 枚举合法的 `"MEDIUM"`，`fixed_version` 置空串而不抛异常。（由 Task 4 `test_osv_detail_handles_vector_moderate_and_no_fix` 覆盖）
5. **中文与单引号字符写入 MySQL 的编码与转义安全**：漏洞描述或项目名称含中文与单引号 `'` 时，写入和读取全链路须保持 UTF-8 无乱码且不触发 SQL 语法错误或注入风险。（由 Task 5 `test_db_utf8_and_quote_escaping` 覆盖）

---

### File Structure Overview

```text
d:\VulnRipple\
├── .gitignore
├── CMakeLists.txt
├── build_and_run.bat
├── config.json
├── sql/
│   └── schema.sql
├── scripts/
│   └── generate_datasets.py
├── data/
│   ├── demo_set/          (nodes.csv, edges.csv, vulns.csv)
│   ├── real_set/          (nodes.csv, edges.csv, vulns.csv)
│   └── samples/           (sample-package-lock.json, sample-Cargo.lock, sample-bom.cdx.json)
├── backend/
│   ├── third_party/       (httplib.h, json.hpp)
│   ├── src/
│   │   ├── graph_engine.h
│   │   ├── graph_engine.cpp
│   │   ├── auth_util.h
│   │   ├── sbom_parser.h
│   │   ├── sbom_parser.cpp
│   │   ├── osv_client.h
│   │   ├── osv_client.cpp
│   │   ├── db_manager.h
│   │   ├── db_manager.cpp
│   │   ├── api_server.h
│   │   ├── api_server.cpp
│   │   └── main.cpp
│   └── tests/
│       ├── test_graph_engine.cpp
│       ├── test_sbom_and_osv.cpp
│       └── test_db_and_api.cpp
└── frontend/
    ├── index.html
    ├── vendor/            (vue.global.prod.js, force-graph.min.js, echarts.min.js)
    ├── css/
    │   └── light_theme.css
    └── js/
        ├── app.js
        ├── graph_view.js
        └── charts_view.js
```

---

### Task 1: 工程脚手架、第三方单头文件、MySQL 建表脚本与内置数据集生成

**Files:**
- Create: `.gitignore`
- Create: `CMakeLists.txt`
- Create: `config.json`
- Create: `sql/schema.sql`
- Create: `scripts/generate_datasets.py`
- Create: `backend/third_party/httplib.h`
- Create: `backend/third_party/json.hpp`
- Create: `data/demo_set/nodes.csv`, `data/demo_set/edges.csv`, `data/demo_set/vulns.csv`
- Create: `data/real_set/nodes.csv`, `data/real_set/edges.csv`, `data/real_set/vulns.csv`
- Create: `data/samples/sample-package-lock.json`, `data/samples/sample-Cargo.lock`, `data/samples/sample-bom.cdx.json`

**Interfaces:**
- Produces:
  - `config.json`: `{ "mysql": { "host": "127.0.0.1", "port": 3306, "user": "root", "password": "", "database": "ssc_vuln_platform" }, "server": { "host": "127.0.0.1", "port": 8080, "frontend_dir": "frontend", "data_dir": "data", "schema_file": "sql/schema.sql" } }`
  - `sql/schema.sql`: 定义 `users`, `projects`, `components`, `dependencies`, `vulnerabilities`, `scan_records` 6 张表（字段严格对齐 Spec 第 3 节）及 `admin` / `analyst` 初始记录。
  - `CMakeLists.txt`: 配置 MSVC C++17、`/utf-8`、`NOMINMAX`、`_WIN32_WINNT=0x0A00`，查找 `C:/Program Files/MySQL/MySQL Server 9.6/include` 与 `lib/libmysql.lib`，链接 `ws2_32` 与 `winhttp`，启用 `enable_testing()`。

- [ ] **Step 1: 初始化 Git 仓库与 `.gitignore`，下载 `httplib.h` 与 `json.hpp`**

初始化 `git init`，在 `.gitignore` 忽略 `build/`, `*.exe`, `*.dll`, `*.obj`, `*.pdb`, `config.local.json`。将稳定版 `yhirose/cpp-httplib` 单头文件保存至 `backend/third_party/httplib.h`，将 `nlohmann/json` 单头文件保存至 `backend/third_party/json.hpp`。

- [ ] **Step 2: 编写 `config.json` 与 `sql/schema.sql`**

按 Spec 第 3 节编写完整 `sql/schema.sql`（所有 `CREATE TABLE IF NOT EXISTS` 按外键拓扑序排列：`users` -> `projects` -> `components` -> `dependencies` -> `vulnerabilities` -> `scan_records`）。预置账号密码采用固定盐值格式 `vrsalt$...`（与 Task 3 `auth_util.h` 的 `verify_password` 对齐：`admin / admin123` 为 `ADMIN`，`analyst / 123456` 为 `ANALYST`）。

- [ ] **Step 3: 编写 `scripts/generate_datasets.py` 并生成 `demo_set`、`real_set` 与 `samples`**

脚本确定性生成：
- `data/demo_set/`：42 个企业微服务与开源底层组件节点（含 `log4j-core@2.14.1`、`openssl@3.0.0` 等）、68 条边（含 1~4 跳传播链、7 条 `DEV` 测试依赖边、1 条双路径 `DEV+RUNTIME` 案例、2 个高扇出中间枢纽 `company-auth-sdk@2.0.0` 与 `rpc-common@1.5.0`、以及一组局部循环依赖测试组件 `legacy-cycle-a@1.0` <-> `legacy-cycle-b@1.0`），挂载 5 条真实 CVE（含 `CVE-2021-44228`、`CVE-2022-3602` 及各自的 `fixed_version`）。
- `data/real_set/`：约 900 个真实开源组件与依赖拓扑节点、约 2,100 条 `RUNTIME/DEV` 边及 18 条真实开源 CVE 记录。
- `data/samples/`：供 Web 界面直接上传验收的真实格式样本文件 `sample-package-lock.json`、`sample-Cargo.lock`、`sample-bom.cdx.json`。

- [ ] **Step 4: 编写 `CMakeLists.txt` 并验证数据集与头文件完整性**

Run:
```powershell
D:\python\python.exe scripts\generate_datasets.py
Test-Path backend\third_party\httplib.h, backend\third_party\json.hpp, data\demo_set\nodes.csv, data\real_set\nodes.csv
```
Expected: 脚本输出 `demo_set` (~42 nodes) 与 `real_set` (~900 nodes) 统计信息，所有 `Test-Path` 返回 `True`。

- [ ] **Step 5: Commit**

```powershell
git add .gitignore CMakeLists.txt config.json sql/schema.sql scripts/generate_datasets.py data/ backend/third_party/
git commit -m "chore: setup CMake build, MySQL 6-table schema, third-party headers, and datasets"
```

---

### Task 2: 手写 C/C++ 核心图计算引擎 (`graph_engine.h/.cpp`)

**Files:**
- Create: `backend/src/graph_engine.h`
- Create: `backend/src/graph_engine.cpp`
- Create: `backend/tests/test_graph_engine.cpp`
- Modify: `CMakeLists.txt` (添加 `graph_engine` 静态库与 `test_graph_engine` 测试可执行目标)

**Interfaces:**
- Produces (`backend/src/graph_engine.h`):
  ```cpp
  #define MAX_NAME_LEN 128
  #define MAX_VER_LEN  64
  #define MAX_ECO_LEN  32
  #define HASH_BUCKETS 10007

  struct EdgeNode { int target_idx; int edge_db_id; int is_runtime; EdgeNode* next; };
  struct VulnNode { int vuln_db_id; char cve_id[64]; double cvss_score; char severity[16]; char fixed_version[64]; VulnNode* next; };
  struct ComponentVertex {
      int db_id; int graph_idx;
      char name[MAX_NAME_LEN]; char version[MAX_VER_LEN]; char ecosystem[MAX_ECO_LEN];
      int in_degree; int out_degree;
      VulnNode* vuln_head; EdgeNode* dep_head; EdgeNode* rev_head;
  };
  struct HashEntry { char key[256]; int graph_idx; HashEntry* next; };
  struct IntQueue { int* data; int front; int rear; int count; int capacity; };
  struct DependencyGraph {
      ComponentVertex* vertices; int num_vertices; int capacity; int num_edges;
      long long hash_insertions; long long hash_collisions;
      HashEntry* key_table[HASH_BUCKETS];
      HashEntry* id_table[HASH_BUCKETS];
  };

  struct PropagationNodeResult { int db_id; int graph_idx; int depth; int parent_db_id; const char* status; }; // "SOURCE"|"DIRECT"|"TRANSITIVE"|"SAFE"
  struct PropagationEdgeResult { int edge_db_id; int source_db_id; int target_db_id; bool is_runtime; bool is_propagation_edge; bool is_pruned; };
  struct TopoStepItem { int db_id; std::string label; std::string fixed_version; };
  struct TopoLevel { int step; bool is_cycle_group; std::vector<TopoStepItem> nodes; };
  struct HubItem { int db_id; std::string label; int depth; int downstream_cnt; double impact_share_pct; };
  struct PropagationReport {
      std::string target_label;
      int direct_cnt; int trans_cnt; int pruned_cnt; int max_depth; double avg_depth; double vpss_score;
      std::vector<PropagationNodeResult> nodes;
      std::vector<PropagationEdgeResult> links; // direction: vulnerable_dep -> upstream_victim for propagation visualization
      bool has_cycle;
      std::vector<std::string> cycle_nodes;
      std::vector<TopoLevel> topo_levels;
      std::vector<HubItem> top_k_hubs;
  };
  struct BenchmarkPoint {
      int scale_v; int scale_e;
      long long adj_list_bytes; long long adj_matrix_bytes;
      double forward_scan_us; double reverse_bfs_us;
  };

  DependencyGraph* graph_create(int init_capacity = 64);
  void graph_destroy(DependencyGraph* g);
  int graph_add_vertex(DependencyGraph* g, int db_id, const char* name, const char* version, const char* ecosystem);
  bool graph_add_edge(DependencyGraph* g, int edge_db_id, int src_db_id, int dst_db_id, bool is_runtime); // src depends on dst
  void graph_add_vuln(DependencyGraph* g, int vuln_db_id, int comp_db_id, const char* cve_id, double cvss, const char* severity, const char* fixed_ver);
  int graph_find_by_key(const DependencyGraph* g, const char* name_at_ver);
  int graph_find_by_db_id(const DependencyGraph* g, int db_id);
  double graph_avg_bucket_len(const DependencyGraph* g);

  bool graph_analyze_propagation(const DependencyGraph* g, const char* query_type, const char* query_value, bool prune_dev, int top_k, PropagationReport* out_report, std::string* err_msg);
  std::vector<int> graph_reconstruct_shortest_path(const PropagationReport& report, int target_db_id);
  std::vector<BenchmarkPoint> graph_run_benchmarks(const std::vector<int>& scales);
  ```

- [ ] **Step 1: 编写 `backend/tests/test_graph_engine.cpp` 失败单测**

覆盖以下 6 组断言测试：
1. `test_hash_and_dual_adj_list`: 验证 DJB2 插入查找、`in_degree`/`out_degree` 统计与重复边去重。
2. `test_dual_path_dev_pruning` *(Review Focus #1)*: 构造 `S(id=1)`，其中 `T_only(id=2)` 仅经 `DEV` 依赖 `S`（且 `T_sub(id=3)` 经 `RUNTIME` 依赖 `T_only`），而 `Dual(id=4)` 同时经 1 跳 `DEV` 依赖 `S` 和经 `Mid(id=5)` 2 跳 `RUNTIME` 依赖 `S`。断言 `prune_dev = false` 时 `direct_cnt + trans_cnt == 4, pruned_cnt == 0`；`prune_dev = true` 时 `Mid` (`depth=1`) 与 `Dual` (`depth=2`) 仍受影响，`T_only` 与 `T_sub` 被消除，故 `direct_cnt == 1, trans_cnt == 1, pruned_cnt == 2`，且 `S -> Dual` 的 `DEV` 边标记 `is_pruned == true`，最短路径回溯 `Dual` 得到 `[1, 5, 4]`。
3. `test_vpss_exact_formula`: 对已知 `N_total=10, N_direct=2, N_trans=2 (depths 2,3 => L_max=3, L_avg=2.0)` 核对公式手算值误差 `< 1e-2`。
4. `test_kahn_cycle_isolates_true_cycle_and_continues` *(Review Focus #2)*: 构造漏洞源 `S(1)` <- `A(2)` <-> `B(3)`，且顶层网关 `G(4)` -> `B(3)`。断言 `has_cycle == true`，`cycle_nodes` 仅包含 `A@1.0` 和 `B@1.0`（绝不包含 `S@1.0` 或 `G@1.0`），且 `topo_levels` 第 1 步为 `S`、第 2 步为 `[A, B]`（`is_cycle_group == true`）、第 3 步为 `G`（`is_cycle_group == false`）。
5. `test_quicksort_top_k_hubs`: 验证手写快排按 `downstream_cnt` 严格降序输出中间枢纽。
6. `test_benchmark_monotonicity`: 运行 `{1000, 5000}` 规模压测，断言 `adj_list_bytes < adj_matrix_bytes` 且 `reverse_bfs_us < forward_scan_us`。

- [ ] **Step 2: 使用 VS CMake 构建并确认单测尚未通过（缺实现文件失败）**

Run (通过 VS DevCmd 调用内置 `cmake.exe`):
```powershell
cmd /c "`"C:\Program Files\Microsoft Visual Studio\18\Community\Common7\Tools\VsDevCmd.bat`" -arch=x64 && cmake -B build -S . && cmake --build build --target test_graph_engine"
```
Expected: 编译或链接失败（`graph_engine` 符号未实现）。

- [ ] **Step 3: 实现 `backend/src/graph_engine.h` 与 `backend/src/graph_engine.cpp`**

严格使用手写结构体、指针链表、手写循环队列 `IntQueue` 与原地递归快排实现所有接口，中文注释清晰标注每个算法步骤，便于代码讲解：
- `graph_destroy` 遍历释放所有 `EdgeNode`、`VulnNode`、`HashEntry` 与 `vertices` 数组。
- Kahn 阶段遇到环路时，在未出队子集上统计 `rem_in_degree`（被未出队子集内其他节点依赖的次数），用 `IntQueue` 剥离 `rem_in_degree == 0` 的下游无辜节点得到真环集合；每次卡死时选取真环集合中当前最小 `depth` 的连通环节点作为 `is_cycle_group = true` 批次排出，并递减其逆邻接表上游节点的 `sub_out_degree`，使上游正常节点入队续排。

- [ ] **Step 4: 编译并运行 `test_graph_engine` 验证全部断言通过**

Run:
```powershell
cmd /c "`"C:\Program Files\Microsoft Visual Studio\18\Community\Common7\Tools\VsDevCmd.bat`" -arch=x64 && cmake --build build --config Release --target test_graph_engine && ctest --test-dir build -C Release -R test_graph_engine --output-on-failure"
```
Expected: `100% tests passed, 0 tests failed`。

- [ ] **Step 5: Commit**

```powershell
git add CMakeLists.txt backend/src/graph_engine.h backend/src/graph_engine.cpp backend/tests/test_graph_engine.cpp
git commit -m "feat(engine): implement handwritten dual-adjacency graph engine, reverse BFS, VPSS, Kahn cycle peeling, and benchmarks"
```

---

### Task 3: 多格式真实锁文件/SBOM 解析器与鉴权工具 (`sbom_parser`, `auth_util`)

**Files:**
- Create: `backend/src/auth_util.h`
- Create: `backend/src/sbom_parser.h`
- Create: `backend/src/sbom_parser.cpp`
- Create: `backend/tests/test_sbom_and_osv.cpp`
- Modify: `CMakeLists.txt` (添加 `test_sbom_and_osv` 目标)

**Interfaces:**
- Produces (`backend/src/auth_util.h`):
  ```cpp
  struct AuthSession { int user_id; std::string username; std::string role; std::string token; };
  std::string sha256_hex(const std::string& input);
  std::string hash_password_salted(const std::string& plain, const std::string& salt = "vrsalt");
  bool verify_password_salted(const std::string& plain, const std::string& stored_hash);
  class SessionManager {
  public:
      std::string create_session(int user_id, const std::string& username, const std::string& role);
      bool validate_token(const std::string& bearer_or_token, AuthSession* out_session) const;
  };
  ```
- Produces (`backend/src/sbom_parser.h`):
  ```cpp
  struct ParsedComponent { std::string temp_id; std::string name; std::string version; std::string ecosystem; };
  struct ParsedDependency { int src_idx; int dst_idx; bool is_runtime; }; // src_idx depends on dst_idx
  struct ParsedVulnerability { int comp_idx; std::string cve_id; double cvss_score; std::string severity; std::string fixed_version; std::string description; };
  struct ParsedSBOM {
      std::string detected_source_type; // "NPM_LOCK" | "CARGO_LOCK" | "CYCLONEDX" | "CSV"
      std::vector<ParsedComponent> components;
      std::vector<ParsedDependency> dependencies;
      std::vector<ParsedVulnerability> vulnerabilities;
  };

  bool parse_package_lock_json(const std::string& json_content, const std::string& fallback_proj_name, ParsedSBOM* out, std::string* err);
  bool parse_cargo_lock(const std::string& toml_content, ParsedSBOM* out, std::string* err);
  bool parse_cyclonedx_json(const std::string& json_content, ParsedSBOM* out, std::string* err);
  bool parse_csv_bundle(const std::string& nodes_csv, const std::string& edges_csv, const std::string& vulns_csv, ParsedSBOM* out, std::string* err);
  bool parse_auto_sbom_file(const std::string& filename, const std::string& content, ParsedSBOM* out, std::string* err);
  ```

- [ ] **Step 1: 在 `backend/tests/test_sbom_and_osv.cpp` 编写 SHA-256 鉴权与四类 SBOM 格式解析单测**

覆盖：
1. `test_sha256_and_salted_password`: 校验标准 NIST 向量 `sha256_hex("abc")` 及 `admin123` / `123456` 哈希验证。
2. `test_parse_npm_lock_v3_scoped_and_nested` *(Review Focus #3)*: 构造含根项 `""` (`dependencies: {"@babel/core": "^7.0.0", "foo": "^1.0.0"}`, `devDependencies: {"jest": "^29.0.0"}`)、`"node_modules/@babel/core"` (`dependencies: {"semver": "^7.5.0"}`)、`"node_modules/semver"` (`version: "7.5.4"`)、`"node_modules/foo"` (`dependencies: {"semver": "^6.3.0"}`)、`"node_modules/foo/node_modules/semver"` (`version: "6.3.1"`)、`"node_modules/jest"` (`"dev": true`) 的 v3 lockfile。断言 `@babel/core -> semver@7.5.4`、`foo -> semver@6.3.1` 各自连到正确版本且为 `RUNTIME`，`root -> jest` 为 `DEV`。
3. `test_parse_cargo_lock_multiversion`: 构造同名双版本 `syn 1.0.109` 与 `syn 2.0.48` 的 `Cargo.lock`，断言 `"syn 1.0.109"` 精准绑定 1.x 节点。
4. `test_parse_cyclonedx_and_csv`: 验证 `purl` (`pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1`) 提取生态 `Maven`、边连接与 CSV 三表解析。

- [ ] **Step 2: 编译运行测试确认失败**

Run:
```powershell
cmd /c "`"C:\Program Files\Microsoft Visual Studio\18\Community\Common7\Tools\VsDevCmd.bat`" -arch=x64 && cmake -B build -S . && cmake --build build --config Release --target test_sbom_and_osv"
```
Expected: 编译失败（未实现解析器）。

- [ ] **Step 3: 实现 `auth_util.h` 与 `sbom_parser.h/.cpp`**

- `auth_util.h` 内置零依赖标准 FIPS 180-4 SHA-256 实现与线程安全 `SessionManager`。
- `sbom_parser.cpp` 实现 npm v1/v2/v3、Cargo.lock、CycloneDX JSON（自动识别 `bomFormat == "CycloneDX"` 与 `lockfileVersion` 分发 `parse_auto_sbom_file`）及 RFC-4180 引号安全 CSV 解析，并对 `(name, version)` 与 `(src_idx, dst_idx)` 自动去重。

- [ ] **Step 4: 编译并运行 `test_sbom_and_osv` 验证通过**

Run:
```powershell
cmd /c "`"C:\Program Files\Microsoft Visual Studio\18\Community\Common7\Tools\VsDevCmd.bat`" -arch=x64 && cmake --build build --config Release --target test_sbom_and_osv && ctest --test-dir build -C Release -R test_sbom_and_osv --output-on-failure"
```
Expected: `100% tests passed`。

- [ ] **Step 5: Commit**

```powershell
git add CMakeLists.txt backend/src/auth_util.h backend/src/sbom_parser.h backend/src/sbom_parser.cpp backend/tests/test_sbom_and_osv.cpp
git commit -m "feat(sbom): add SHA-256 auth utility and multi-format parsers for npm, Cargo, CycloneDX, and CSV"
```

---

### Task 4: 基于 Windows WinHTTP 的 OSV.dev 批量漏洞情报匹配器 (`osv_client`)

**Files:**
- Create: `backend/src/osv_client.h`
- Create: `backend/src/osv_client.cpp`
- Modify: `backend/tests/test_sbom_and_osv.cpp`
- Modify: `CMakeLists.txt` (将 `osv_client.cpp` 与 `winhttp` 链接进测试与主库)

**Interfaces:**
- Consumes: `ParsedComponent`, `ParsedVulnerability` from `backend/src/sbom_parser.h`
- Produces (`backend/src/osv_client.h`):
  ```cpp
  struct OsvQueryItem { int component_db_id; std::string name; std::string version; std::string ecosystem; };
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
  ```

- [ ] **Step 1: 在 `backend/tests/test_sbom_and_osv.cpp` 追加 OSV 协议映射与边界响应单测**

追加 `test_osv_detail_handles_vector_moderate_and_no_fix` *(Review Focus #4)*：
1. 输入一条含 `aliases: ["CVE-2021-44228"]`、CVSS v3 向量 `"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"` 且 `events: [{"introduced": "2.0-beta9"}, {"fixed": "2.15.0"}]` 的真实 OSV JSON，断言提取 `cve_id == "CVE-2021-44228"`, `cvss_score >= 9.0`, `severity == "CRITICAL"`, `fixed_version == "2.15.0"`。
2. 输入一条无 `CVE-*` 别名（仅 `id: "GHSA-xxxx-yyyy"`）、无 `severity[]` 数组、仅 `database_specific: {"severity": "MODERATE"}` 且无 `"fixed"` 事件的 OSV JSON，断言 `cve_id == "GHSA-xxxx-yyyy"`, `severity == "MEDIUM"`, `cvss_score == 5.5`, `fixed_version == ""`。

- [ ] **Step 2: 编译运行测试确认失败**

Run:
```powershell
cmd /c "`"C:\Program Files\Microsoft Visual Studio\18\Community\Common7\Tools\VsDevCmd.bat`" -arch=x64 && cmake --build build --config Release --target test_sbom_and_osv"
```
Expected: 链接报错（`osv_client` 函数未定义）。

- [ ] **Step 3: 实现 `backend/src/osv_client.h` 与 `backend/src/osv_client.cpp`**

- 使用 Windows 原生 `<winhttp.h>` (`WinHttpOpen` / `WinHttpConnect(L"api.osv.dev", INTERNET_DEFAULT_HTTPS_PORT)` / `WINHTTP_FLAG_SECURE`，设置 8 秒连接/接收超时) 实现 HTTPS `POST /v1/querybatch`（每批最多 500 项）与 `GET /v1/vulns/{id}`（含 `std::map<std::string, std::string>` 批次详情缓存）。
- 实现标准 CVSS v3.0/v3.1 Base Score 向量计算器（精确解析 `AV/AC/PR/UI/S/C/I/A` 八指标计算 0.0~10.0 分值），当仅有文本等级时按 `CRITICAL->9.5, HIGH->7.5, MODERATE/MEDIUM->5.5, LOW->2.5` 兜底。

- [ ] **Step 4: 编译并运行 `test_sbom_and_osv` 验证全部通过**

Run:
```powershell
cmd /c "`"C:\Program Files\Microsoft Visual Studio\18\Community\Common7\Tools\VsDevCmd.bat`" -arch=x64 && cmake --build build --config Release --target test_sbom_and_osv && ctest --test-dir build -C Release -R test_sbom_and_osv --output-on-failure"
```
Expected: `100% tests passed`。

- [ ] **Step 5: Commit**

```powershell
git add CMakeLists.txt backend/src/osv_client.h backend/src/osv_client.cpp backend/tests/test_sbom_and_osv.cpp
git commit -m "feat(osv): implement WinHTTP OSV.dev batch vulnerability matcher and CVSS v3 vector parser"
```

---

### Task 5: MySQL 数据库持久化层与内存图同步 (`db_manager.h/.cpp`)

**Files:**
- Create: `backend/src/db_manager.h`
- Create: `backend/src/db_manager.cpp`
- Create: `backend/tests/test_db_and_api.cpp`
- Modify: `CMakeLists.txt` (添加链接 `libmysql.lib` 的 `db_manager` 与 `test_db_and_api` 目标，并在构建后自动复制 `libmysql.dll` 至输出目录)

**Interfaces:**
- Consumes: `DependencyGraph` (`graph_engine.h`), `ParsedSBOM` (`sbom_parser.h`), `OsvMatchedVuln` (`osv_client.h`), `auth_util.h`
- Produces (`backend/src/db_manager.h`):
  ```cpp
  struct DbConfig { std::string host; int port; std::string user; std::string password; std::string database; };
  struct ProjectRecord { int id; std::string project_key; std::string name; std::string source_type; std::string description; std::string created_at; int comp_count; int edge_count; int vuln_count; };
  struct ScanRecordRow {
      int id; std::string project_key; std::string query_type; std::string query_target;
      bool prune_dev; int direct_cnt; int trans_cnt; int pruned_cnt; int max_depth;
      double vpss_score; int operator_id; std::string operator_name; std::string scan_time;
  };

  class DbManager {
  public:
      explicit DbManager(const DbConfig& cfg);
      ~DbManager();
      bool init_schema_and_seed(const std::string& schema_sql_path, const std::string& data_dir, std::string* err);
      bool authenticate_user(const std::string& username, const std::string& password, int* out_uid, std::string* out_role);

      std::vector<ProjectRecord> list_projects();
      bool get_project_by_key(const std::string& key, ProjectRecord* out);
      bool import_project_sbom(const std::string& project_key, const std::string& name, const std::string& desc, const ParsedSBOM& sbom, bool overwrite, int* out_proj_id, std::string* err);
      bool delete_project(const std::string& project_key, std::string* err);

      bool load_project_graph(const std::string& project_key, DependencyGraph** out_graph, std::string* err);
      std::vector<OsvQueryItem> get_project_osv_items(const std::string& project_key);
      int upsert_osv_vulnerabilities(const std::string& project_key, const std::vector<OsvMatchedVuln>& vulns, std::string* err);

      nlohmann::json list_components(const std::string& project_key, const std::string& q, int page, int size, const DependencyGraph* g);
      bool add_component(const std::string& project_key, const std::string& name, const std::string& version, const std::string& eco, int* out_id, std::string* err);
      bool delete_component(int comp_id, std::string* err);

      nlohmann::json list_dependencies(const std::string& project_key, const std::string& q, int page, int size);
      bool add_dependency(const std::string& project_key, int src_id, int dst_id, const std::string& dep_scope, int* out_id, std::string* err);
      bool delete_dependency(int edge_id, std::string* err);

      nlohmann::json list_vulnerabilities(const std::string& project_key, const std::string& q);
      bool add_vulnerability(const std::string& project_key, int comp_id, const std::string& cve_id, double cvss, const std::string& sev, const std::string& fixed_ver, const std::string& desc, int* out_id, std::string* err);
      bool delete_vulnerability(int vuln_id, std::string* err);

      int insert_scan_record(const std::string& project_key, const std::string& qtype, const std::string& qtarget, bool prune_dev, const PropagationReport& rep, int operator_id);
      std::vector<ScanRecordRow> list_scan_records(const std::string& project_key, int operator_id, const std::string& role);
      bool get_scan_record_by_id(int scan_id, ScanRecordRow* out_row);
  };
  ```

- [ ] **Step 1: 在 `backend/tests/test_db_and_api.cpp` 编写 MySQL CRUD、事务导入、图加载与中文/引号转义测试**

读取 `config.json` 连接独立测试库 `ssc_vuln_platform_test`（若本机 `MySQL92` 服务未启动或连接被拒，清晰输出提示并测试失败以便及时启动服务）：
1. `test_schema_init_and_seed`: 验证自动建库建表、预置账号 `admin/admin123` 登录校验，以及 `demo` / `real` 自动入库并 `load_project_graph` 加载出与 CSV 一致的顶点数/边数。
2. `test_db_utf8_and_quote_escaping` *(Review Focus #5)*: 导入含中文名 `"支付核心网关'v2"` 与漏洞描述 `"Apache Log4j2 'JNDI' 远程代码执行漏洞（高危）"` 的项目、组件、依赖边与漏洞，读回并断言字符串逐字节完全相等，无乱码与 SQL 报错。

- [ ] **Step 2: 编译確認链接失败**

Run:
```powershell
cmd /c "`"C:\Program Files\Microsoft Visual Studio\18\Community\Common7\Tools\VsDevCmd.bat`" -arch=x64 && cmake -B build -S . && cmake --build build --config Release --target test_db_and_api"
```
Expected: 编译失败（`DbManager` 未实现）。

- [ ] **Step 3: 实现 `backend/src/db_manager.h` 与 `backend/src/db_manager.cpp`**

- 使用互斥锁保护 `MYSQL*` 连接（或每次操作使用线程安全封装 + `mysql_ping` 自动重连 + `SET NAMES utf8mb4`）。
- 所有动态字符串参数一律经过 `mysql_real_escape_string` 转义封装 `esc(conn, str)`。
- `import_project_sbom` 开启 `START TRANSACTION`，批量拼装多值 `INSERT INTO components/dependencies/vulnerabilities` 以确保 2,000 节点项目在 200ms 内完成入库，异常时 `ROLLBACK`。

- [ ] **Step 4: 确保 MySQL 服务运行，执行 `test_db_and_api` 验证数据库测试通过**

检查 `MySQL92` 服务状态（若未启动则启动或提示校对 `config.json` 密码），然后执行：
```powershell
cmd /c "`"C:\Program Files\Microsoft Visual Studio\18\Community\Common7\Tools\VsDevCmd.bat`" -arch=x64 && cmake --build build --config Release --target test_db_and_api && ctest --test-dir build -C Release -R test_db_and_api --output-on-failure"
```
Expected: `100% tests passed`，并在测试收尾清理 `ssc_vuln_platform_test` 临时库。

- [ ] **Step 5: Commit**

```powershell
git add CMakeLists.txt backend/src/db_manager.h backend/src/db_manager.cpp backend/tests/test_db_and_api.cpp
git commit -m "feat(db): implement MySQL 6-table persistence, batch SBOM transaction import, and memory graph loader"
```

---

### Task 6: RESTful API 服务层、RBAC 权限拦截与一键构建运行脚本 (`api_server`, `main.cpp`)

**Files:**
- Create: `backend/src/api_server.h`
- Create: `backend/src/api_server.cpp`
- Create: `backend/src/main.cpp`
- Create: `build_and_run.bat`
- Modify: `backend/tests/test_db_and_api.cpp` (追加 HTTP 端到端接口与 RBAC 集成测试)
- Modify: `CMakeLists.txt` (添加 `vuln_ripple` 主程序目标)

**Interfaces:**
- Consumes: `DbManager`, `DependencyGraph`, `SessionManager`, `sbom_parser.h`, `osv_client.h`
- Produces (`backend/src/api_server.h`):
  ```cpp
  class ApiServer {
  public:
      ApiServer(DbManager& db, const std::string& frontend_dir);
      ~ApiServer();
      bool reload_all_graphs(std::string* err);
      bool reload_project_graph(const std::string& project_key, std::string* err);
      void setup_routes();
      int bind_to_any_port(const std::string& host = "127.0.0.1"); // 供集成测试绑定临时端口
      bool listen_after_bind();
      bool listen(const std::string& host, int port);
      void stop();
  };
  ```
- 完整实现 Spec 第 6 节全部 21 个 REST 端点，其中：
  - `POST /api/projects/import` 同时支持 `multipart/form-data`（单锁文件 `file` 或三表 `nodes_file`/`edges_file`/`vulns_file`）及 JSON `{ project_key, name, filename, content }`。
  - `GET /api/analyze/export?scan_id=N` 重跑或取缓存的对应扫描结果，输出带 UTF-8 BOM (`\xEF\xBB\xBF`) 的 CSV 文件流（Excel 打开中文不乱码），列包含：`组件ID,组件名称,当前版本,生态,风险状态,传播跳数,最短暴露链,关联CVE,建议修复版本`。

- [ ] **Step 1: 在 `backend/tests/test_db_and_api.cpp` 追加 HTTP 接口与 RBAC 权限集成测试**

启动后台线程运行 `ApiServer`（绑定 `127.0.0.1` 随机空闲端口），用 `httplib::Client` 验证：
1. 未带 Token 请求 `GET /api/projects` 返回 HTTP 401 / `code: 401`。
2. 用 `analyst / 123456` 登录获取 Token，访问 `GET /api/graph/global?project=demo` 与 `POST /api/analyze/propagate` (`CVE-2021-44228`, `prune_dev: true`) 返回 `code: 200` 及非空 `nodes`/`topo_levels`/`top_k_hubs`；但调用 `POST /api/components` 或 `DELETE /api/projects/demo` 必须被拦截返回 `code: 403`。
3. 用 `admin / admin123` 登录，调用 `POST /api/projects/import` 上传 `data/samples/sample-package-lock.json` 建立新项目 `npm_test`，验证新项目出现在 `GET /api/projects`，随后测试手动新增组件 + 新增依赖边 + 新增漏洞 + 传播追踪 + `GET /api/analyze/path` + `GET /api/analyze/export` 返回含 BOM 的 CSV。

- [ ] **Step 2: 编译确认失败**

Run:
```powershell
cmd /c "`"C:\Program Files\Microsoft Visual Studio\18\Community\Common7\Tools\VsDevCmd.bat`" -arch=x64 && cmake -B build -S . && cmake --build build --config Release"
```
Expected: 编译失败（`ApiServer` 与 `main.cpp` 尚未实现）。

- [ ] **Step 3: 实现 `api_server.h/.cpp`、`main.cpp` 与 `build_and_run.bat`**

- `ApiServer` 使用 `std::mutex` 保护内存图注册表 `std::map<std::string, DependencyGraph*>` 与最近扫描报告缓存 `std::map<int, PropagationReport>`（同时支持按 `project_key` 取最近一次报告供 `GET /api/analyze/path?project=demo&target_id=...` 无缝调用）。
- `main.cpp` 读取 `config.json`，调用 `db.init_schema_and_seed(...)`、`server.reload_all_graphs(...)`，打印清晰的监听地址 `http://127.0.0.1:8080` 并阻塞监听。
- `build_and_run.bat` 自动调用 `VsDevCmd.bat -arch=x64`、执行 CMake Release 构建、确保 `libmysql.dll` 位于可执行文件同目录、启动 `vuln_ripple.exe` 并自动打开默认浏览器。

- [ ] **Step 4: 编译全量目标并运行全部后端测试套件**

Run:
```powershell
cmd /c "`"C:\Program Files\Microsoft Visual Studio\18\Community\Common7\Tools\VsDevCmd.bat`" -arch=x64 && cmake --build build --config Release && ctest --test-dir build -C Release --output-on-failure"
```
Expected: `test_graph_engine`、`test_sbom_and_osv`、`test_db_and_api` 3 套测试 100% 通过，`build/Release/vuln_ripple.exe` 成功生成。

- [ ] **Step 5: Commit**

```powershell
git add CMakeLists.txt build_and_run.bat backend/src/api_server.h backend/src/api_server.cpp backend/src/main.cpp backend/tests/test_db_and_api.cpp
git commit -m "feat(api): implement RESTful server, RBAC enforcement, UTF-8 BOM CSV export, and one-click build script"
```

---

### Task 7: 类 Obsidian 白色极简前端与四大业务可视化页面 (`frontend/`)

**Files:**
- Create: `frontend/vendor/vue.global.prod.js`
- Create: `frontend/vendor/force-graph.min.js`
- Create: `frontend/vendor/echarts.min.js`
- Create: `frontend/index.html`
- Create: `frontend/css/light_theme.css`
- Create: `frontend/js/graph_view.js`
- Create: `frontend/js/charts_view.js`
- Create: `frontend/js/app.js`

**Interfaces:**
- Consumes: Task 6 `/api/*` REST JSON endpoints
- Produces:
  - 本地离线前端单页应用（`http://127.0.0.1:8080/`），包含登录遮罩层、左侧白色极简导航栏、顶部项目工作区选择器与四大核心业务视图。

- [ ] **Step 1: 下载并校验本地内置前端静态库至 `frontend/vendor/`**

下载生产压缩版 `vue@3` (`vue.global.prod.js`)、`force-graph` (`force-graph.min.js`)、`echarts@5` (`echarts.min.js`) 保存至 `frontend/vendor/`，确保每个文件非空且包含对应全局变量（`Vue`, `ForceGraph`, `echarts`）。

- [ ] **Step 2: 编写 `frontend/css/light_theme.css` 与 `frontend/index.html`**

严格遵循 Spec 第 7 节色彩与视觉规范：
- 主背景 `#f8fafc`，卡片/侧边栏纯白 `#ffffff` + `1px solid #e2e8f0` 细边框，主强调色 `#2563eb`；图谱容器背景采用 CSS 径向渐变绘制 `#e2e8f0` 极淡点阵网格（类 Obsidian 浅色图谱质感）。
- 右上角毛玻璃浮动筛选卡（`rgba(255,255,255,0.88)` + `backdrop-filter: blur(8px)`）+ 右侧滑出式“最短暴露链详情抽屉”。
- 完整布局四大视图：
  1. **漏洞传播图谱**（项目切换、按 CVE / 按组件搜索联想下拉框、5 张统计指标卡、白底 `force-graph` 画布、毛玻璃控制面板、最短路径详情抽屉）
  2. **拓扑修复规划与高危枢纽**（左侧分步升级时间轴：展示 `Step N`、组件当前版本 -> 绿色 `建议升级: vX.Y.Z` 徽章、环路告警横幅与“协同升级批次”标识；右侧 ECharts Top-K 高危传播枢纽柱状图，点击柱条可一键跳回图谱聚焦该枢纽）
  3. **SBOM 项目资产与情报中心**（子面板：① 项目管理与锁文件导入 `package-lock.json / Cargo.lock / CycloneDX / CSV` + 一键同步 OSV.dev 真实漏洞；② 组件管理；③ 有向依赖边管理；④ 漏洞管理与历史审计对比；`ANALYST` 登录时自动隐藏所有写操作控件）
  4. **图引擎性能基准实验室**（当前项目哈希表桶负载与冲突率实时卡片 + 1k/5k/10k/20k/50k 规模勾选压测 + ECharts 内存占用对比图与查询耗时对比折线图 + 一键导出白底高清 PNG 按钮）

- [ ] **Step 3: 实现 `frontend/js/graph_view.js`、`frontend/js/charts_view.js` 与 `frontend/js/app.js`**

- `graph_view.js` 封装 `ForceGraph` Canvas 渲染器：
  - 节点配色：安全 `#cbd5e1`、漏洞源 `#dc2626`、1 跳 `#ea580c`、2 跳+ `#d97706`；半径 `Math.sqrt((node.in_degree || 0) + 1) * 3.5 + 2`。
  - `nodeCanvasObject` 实现 LOD 标签：当 `globalScale >= 1.5` 或节点为漏洞源 / 悬停焦点 / 当前最短路径节点时绘制白描边深灰文字 `#0f172a`，其余缩放状态下隐藏普通标签保证千级节点清爽不糊。
  - 悬停或点击受影响节点时触发**聚光灯压暗**（非最短路径节点与连线透明度降至 `0.15`），最短暴露链连线加粗为 `#dc2626` 并启用 `linkDirectionalParticles(4)` 红色粒子沿传播方向流动；被剪枝的 `DEV` 边采用 `ctx.setLineDash([4, 4])` 绘制 `#94a3b8` 浅灰虚线。
- `charts_view.js` 封装 ECharts 浅色白底图表与 `getDataURL({ pixelRatio: 2, backgroundColor: '#ffffff' })` 白底高清 PNG 下载，以及窗口 `resize` 自适应。
- `app.js` 实现 Vue 3 响应式状态、Token 持久化、错误 Toast 提示与全部 API 交互闭环。

- [ ] **Step 4: 启动后端服务并通过内置浏览器做完整端到端验收**

启动 `build\Release\vuln_ripple.exe`，打开 `http://127.0.0.1:8080` 逐项实测确认：
1. 使用 `admin / admin123` 登录，切换 `demo` 与 `real` 项目，图谱流畅渲染无控制台报错。
2. 搜索 `CVE-2021-44228` 开始追踪，切换“仅生产依赖 (剪枝 DEV)”开关观察指标卡与虚线变化；点击受影响业务节点观察聚光灯压暗、红色粒子流与右侧最短暴露链抽屉；点击“导出整改 CSV”成功下载报告。
3. 切换到“拓扑修复规划”页，确认分步升级顺序、建议修复版本号、环路精确告警与 Top-K 枢纽柱状图正常展示。
4. 切换到“SBOM 项目资产与情报中心”页，上传 `data/samples/sample-package-lock.json` 创建新项目，点击“同步 OSV.dev 漏洞”拉取真实漏洞并成功在图谱追踪；切换 `analyst / 123456` 登录确认写按钮隐藏且权限隔离生效。
5. 切换到“图引擎性能基准实验室”页，运行压测确认双 ECharts 图表正常绘制并可导出白底 PNG。

- [ ] **Step 5: Commit**

```powershell
git add frontend/
git commit -m "feat(frontend): implement white minimalist Obsidian-style graph UI, ECharts views, and SBOM/OSV workspace"
```
