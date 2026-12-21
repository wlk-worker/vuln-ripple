# 《基于有向图与BFS的软件供应链漏洞传播可视化分析平台》系统开发文档

## 1. 项目概述与开发硬性约束

本项目针对网络空间安全专业《数据结构课程设计》与数据库课程要求设计，旨在构建一个轻量级软件成分分析（SCA）与供应链漏洞应急排查平台。平台将开源组件依赖清单（SBOM）与 CVE 漏洞情报持久化存储在关系型数据库中，并在 C/C++ 后端加载为内存有向图，完成毫秒级漏洞波及追踪、最短暴露链还原、自底向上修复规划与性能对比实验，前端采用**白色极简浅色主题（类 Obsidian 浅色图谱风格）**进行交互式可视化展示。

**给开发工具（AI / 开发者）的硬性工程约束：**
1. **严禁控制台交付**：所有业务操作、漏洞查询、结果展示与性能压测必须通过 Web 可视化界面完成。
2. **核心数据结构必须手写并独立隔离**：为了便于课程答辩讲解源码，**正/逆邻接表、链地址法哈希表、BFS 循环队列、Kahn 拓扑排序队列、快速排序**必须采用清晰易懂的 C 风格结构体与指针手写，集中在 `backend/src/graph_engine.h` 与 `backend/src/graph_engine.cpp` 中，核心算法内部禁止用 `std::unordered_map`、`std::queue`、`std::vector` 邻接表黑盒替代。
3. **轻量化构建**：C++ 后端仅引入单头文件第三方库（`cpp-httplib`、`nlohmann/json`）及数据库驱动，避免引入重型框架导致编译环境配置失败。
4. **“数据库持久化 + 内存图计算”分工明确**：数据库负责资产与审计日志的 CRUD；图遍历、路径追踪、模拟修复与性能压测全部在 C++ 内存图引擎中执行。

---

## 2. 总体技术架构与工程目录

### 2.1 技术选型

| 层级 | 选型方案 | 职责说明 |
| :--- | :--- | :--- |
| **前端可视化** | HTML5 + CSS3（白色极简浅色风）+ Vue 3（CDN） | 单页/多视图交互界面、表单管理、状态切换，无需复杂 Node 打包 |
| **图谱与图表** | **`force-graph`**（Canvas）+ **ECharts**（CDN） | `force-graph` 实现类 Obsidian 浅色 2,000+ 节点流畅图谱；ECharts 绘制 Top-K 枢纽柱状图与性能压测折线图 |
| **后端服务** | C++17 + `cpp-httplib` + `nlohmann/json` | 提供 RESTful JSON API，静态托管前端页面，调用核心图计算引擎 |
| **核心图引擎** | 手写 C/C++ 数据结构模块（`graph_engine`） | 哈希映射、正/逆邻接表建图、逆向 BFS、VPSS 评分、拓扑排序、模拟止血与压测 |
| **关系型数据库** | **MySQL 8.0**（通过 `db_manager` 抽象，可按环境兼容 SQLite 3） | 存储 5 张核心业务表，支持主外键约束、多条件查询与历史扫描留痕 |
| **数据预处理** | Python 3 脚本 | 清洗开源依赖锁文件/漏洞库为标准 CSV，生成精简演示集与压测合成 DAG |

### 2.2 推荐项目目录结构

```text
SupplyChainVulnPlatform/
├── CMakeLists.txt                  # C++ 跨平台构建配置
├── sql/
│   └── schema.sql                  # 5 张核心表建表 SQL 与初始账号数据
├── data/
│   ├── demo_set/                   # 精简答辩演示集 (30~50节点，含DEV边、枢纽、环路测试)
│   │   ├── nodes.csv
│   │   ├── edges.csv
│   │   └── vulns.csv
│   └── real_set/                   # 真实开源生态切片集 (500~2000节点)
├── scripts/
│   ├── extract_real_sbom.py        # 从 Cargo.lock / package-lock.json / apt 提取真实数据
│   └── generate_demo_and_bench.py  # 生成精简演示集与幂律分布合成压测集
├── backend/
│   ├── third_party/                # 单头文件依赖: httplib.h, json.hpp
│   └── src/
│       ├── main.cpp                # HTTP 路由注册、静态文件托管、服务启动
│       ├── graph_engine.h          # 【答辩核心】手写数据结构声明
│       ├── graph_engine.cpp        # 【答辩核心】哈希表、正/逆邻接表、BFS、拓扑排序、快排、压测
│       ├── db_manager.h            # 数据库连接与 CRUD 接口封装
│       ├── db_manager.cpp          # SQL 执行、CSV 批量入库与内存图同步加载
│       └── auth_util.h             # 简易密码哈希 (SHA-256) 与 Token 鉴权
└── frontend/
    ├── index.html                  # 主页面入口（登录遮罩 + 左侧导航 + 4大视图）
    ├── css/
    │   └── light_theme.css         # 白色极简浅色主题与毛玻璃浮动面板样式
    └── js/
        ├── app.js                  # Vue 3 状态管理与 API 调用
        ├── graph_view.js           # force-graph 浅色渲染、聚光灯、粒子流与 LOD 逻辑
        └── charts_view.js          # ECharts Top-K 柱状图与性能压测折线图
```

---

## 3. 数据库设计（MySQL 8.0）

采用第三范式设计 5 张核心关系表，涵盖资产管理、有向依赖边、漏洞情报、扫描审计与角色权限控制（RBAC）。

```sql
CREATE DATABASE IF NOT EXISTS ssc_vuln_platform DEFAULT CHARSET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE ssc_vuln_platform;

-- 1. 平台用户表（权限隔离：ADMIN 可写可导入，ANALYST 只读分析）
CREATE TABLE users (
    id INT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(64) NOT NULL UNIQUE,
    password_hash VARCHAR(128) NOT NULL COMMENT 'SHA-256加盐摘要',
    role ENUM('ADMIN', 'ANALYST') NOT NULL DEFAULT 'ANALYST',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- 2. 组件资产表（图的顶点）
CREATE TABLE components (
    id INT AUTO_INCREMENT PRIMARY KEY,
    dataset_name VARCHAR(32) NOT NULL DEFAULT 'demo' COMMENT '所属数据集: demo / real',
    name VARCHAR(128) NOT NULL COMMENT '组件包名，如 log4j-core',
    version VARCHAR(64) NOT NULL COMMENT '版本号，如 2.14.1',
    ecosystem VARCHAR(32) NOT NULL DEFAULT 'Maven' COMMENT '生态类型: Maven/npm/Cargo/APT',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY uk_dataset_pkg_ver (dataset_name, name, version),
    INDEX idx_dataset (dataset_name)
);

-- 3. 依赖关系表（图的有向边：src_id 依赖 dst_id）
CREATE TABLE dependencies (
    id INT AUTO_INCREMENT PRIMARY KEY,
    dataset_name VARCHAR(32) NOT NULL DEFAULT 'demo',
    src_id INT NOT NULL COMMENT '上游依赖者组件ID',
    dst_id INT NOT NULL COMMENT '被依赖的底层组件ID',
    dep_scope ENUM('RUNTIME', 'DEV') NOT NULL DEFAULT 'RUNTIME' COMMENT 'RUNTIME=生产可达, DEV=仅测试期依赖',
    CONSTRAINT fk_dep_src FOREIGN KEY (src_id) REFERENCES components(id) ON DELETE CASCADE,
    CONSTRAINT fk_dep_dst FOREIGN KEY (dst_id) REFERENCES components(id) ON DELETE CASCADE,
    UNIQUE KEY uk_edge (dataset_name, src_id, dst_id)
);

-- 4. 漏洞情报表（挂载在组件上的 CVE 标签）
CREATE TABLE vulnerabilities (
    id INT AUTO_INCREMENT PRIMARY KEY,
    dataset_name VARCHAR(32) NOT NULL DEFAULT 'demo',
    cve_id VARCHAR(32) NOT NULL COMMENT '如 CVE-2021-44228',
    component_id INT NOT NULL,
    cvss_score DECIMAL(3,1) NOT NULL COMMENT '单个漏洞静态评分 0.0~10.0',
    severity ENUM('LOW', 'MEDIUM', 'HIGH', 'CRITICAL') NOT NULL,
    description TEXT,
    CONSTRAINT fk_vuln_comp FOREIGN KEY (component_id) REFERENCES components(id) ON DELETE CASCADE,
    INDEX idx_cve (cve_id)
);

-- 5. 历史分析审计表（持久化每次漏洞追踪结果，支持历史回溯与剪枝对比）
CREATE TABLE scan_records (
    id INT AUTO_INCREMENT PRIMARY KEY,
    dataset_name VARCHAR(32) NOT NULL,
    query_target VARCHAR(128) NOT NULL COMMENT '输入的 CVE 编号或组件名@版本',
    prune_dev TINYINT(1) NOT NULL DEFAULT 1 COMMENT '是否开启生产环境剪枝',
    direct_cnt INT NOT NULL COMMENT '1跳直接受影响组件数',
    trans_cnt INT NOT NULL COMMENT '2跳及以上间接受影响组件数',
    pruned_cnt INT NOT NULL DEFAULT 0 COMMENT '被剪枝消除的误报数',
    max_depth INT NOT NULL COMMENT '最大传播跳数',
    vpss_score DECIMAL(4,2) NOT NULL COMMENT '综合传播影响分 0.00~10.00',
    operator_id INT NOT NULL,
    scan_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_scan_user FOREIGN KEY (operator_id) REFERENCES users(id)
);
```

---

## 4. C/C++ 核心数据结构与算法模块设计 (`graph_engine`)

### 4.1 核心结构体定义

`graph_engine.h` 采用**链地址法哈希表 + 正/逆邻接表双索引**构建稀疏有向图：
* **正向邻接表 (`dep_head`)**：记录“我依赖谁”（$A \to B$），用于查看单个组件的完整 BOM 树。
* **逆向邻接表 (`rev_head`)**：记录“谁依赖我”（$B \to A$），用于在 $O(V + E)$ 内从漏洞底层库向上反向追踪所有下游受害者。

```cpp
#define MAX_NAME_LEN 128
#define MAX_VER_LEN  64
#define HASH_BUCKETS 10007  // 质数桶大小，降低哈希冲突

// 1. 有向边节点
typedef struct EdgeNode {
    int target_id;          // 目标节点在图数组中的下标 (0 ~ num_vertices-1)
    int is_runtime;         // 1=生产环境依赖(RUNTIME), 0=仅测试期依赖(DEV, 可剪枝)
    struct EdgeNode* next;
} EdgeNode;

// 2. 挂载在组件上的漏洞链表节点
typedef struct VulnNode {
    char cve_id[32];
    double cvss_score;
    char severity[16];
    struct VulnNode* next;
} VulnNode;

// 3. 图顶点结构体（代表一个 组件名@版本号）
typedef struct ComponentVertex {
    int db_id;                      // 对应数据库 components.id
    int graph_idx;                  // 内存数组下标
    char name[MAX_NAME_LEN];
    char version[MAX_VER_LEN];
    int in_degree;                  // 被依赖次数（逆边数，前端据此计算节点圆点大小）
    int out_degree;                 // 依赖外部库数量（正边数）
    VulnNode* vuln_head;            // 关联的 CVE 列表
    EdgeNode* dep_head;             // 正向邻接表：A -> B (A 依赖 B)
    EdgeNode* rev_head;             // 逆向邻接表：B -> A (B 被 A 依赖)
} ComponentVertex;

// 4. 链地址法哈希表节点 ("name@version" -> graph_idx, 另建 db_id -> graph_idx 映射)
typedef struct HashEntry {
    char key[MAX_NAME_LEN + MAX_VER_LEN + 2];
    int graph_idx;
    struct HashEntry* next;
} HashEntry;

// 5. 手写循环队列（供 BFS 与 Kahn 拓扑排序共用）
typedef struct IntQueue {
    int* data;
    int front;
    int rear;
    int capacity;
} IntQueue;

// 6. 依赖图主控结构
typedef struct DependencyGraph {
    ComponentVertex* vertices;      // 动态扩容顶点数组
    int num_vertices;
    int capacity;
    int num_edges;
    HashEntry* key_table[HASH_BUCKETS]; // 按 "name@version" 查找
    HashEntry* id_table[HASH_BUCKETS];  // 按 db_id 字符串查找
} DependencyGraph;
```

### 4.2 六大核心算法实现规范

#### 算法 1：字符串哈希映射（FNV-1a / DJB2 + 链地址法）
* 将 `"name@version"` 字符串通过 DJB2 哈希函数映射到 `[0, HASH_BUCKETS - 1]`，采用头插法处理冲突。
* 统计建图过程中的哈希冲突次数与平均链长，供性能监控接口展示。

#### 算法 2：多源逆向 BFS 漏洞传播追踪、可达性剪枝与最短路径还原
* **输入**：起点集合 `start_indices[]`（输入组件时为 1 个起点；输入 CVE 时先查出该 CVE 关联的所有受影响组件版本，全部作为起点）、剪枝开关 `prune_dev`（布尔）、模拟修复阻断集合 `blocked_flags[]`（布尔数组）。
* **步骤**：
  1. 初始化数组 `dist[v] = -1`（最短跳数）、`parent[v] = -1`（最短路径前驱节点）。
  2. 将所有未阻断的起点入队，设 `dist[s] = 0`。
  3. 队列非空时出队 `u`，遍历 `vertices[u].rev_head` 上的每条逆边 `(u -> v)`：
     * 若 `prune_dev == true` 且 `edge->is_runtime == 0`，跳过该边（同时记录一条被剪枝边，用于统计误报消减率）。
     * 若 `blocked_flags[v] == true`（该节点正在进行“模拟修复”阻断），跳过。
     * 若 `dist[v] == -1`，置 `dist[v] = dist[u] + 1`、`parent[v] = u`，并将 `v` 入队。
  4. **最短路径还原**：当用户点击任意受影响节点 `target` 时，沿 `parent[target]` 逆向回溯至 `dist == 0` 的漏洞源，输出完整中毒依赖链（如 `log4j-core@2.14.1 -> auth-sdk@2.0 -> pay-gateway@3.1`）。

#### 算法 3：VPSS 动态传播影响评分计算
依据 BFS 统计出的直接受影响节点数 $N_{direct}$（`dist == 1`）、间接受影响节点数 $N_{trans}$（`dist > 1`）、全图总节点数 $N_{total}$、最大传播跳数 $L_{max}$ 和平均传播跳数 $L_{avg}$，按以下公式计算 0~10 分的综合传播评分（参考参数：$\gamma = 50$，$w_1 = 1.0$，$w_2 = 0.6$，$L_{norm} = 10$，$k = 2.0$）：

$$PBF = \ln\left(1 + \gamma \cdot \frac{w_1 N_{direct} + w_2 N_{trans}}{N_{total}}\right)$$

$$PDF = 1 + \frac{L_{max} + L_{avg}}{2 \cdot L_{norm}}$$

$$VPSS = 10 \times \left(1 - e^{-\frac{PBF \cdot PDF}{k}}\right)$$

#### 算法 4：Kahn 拓扑排序（自底向上安全修复规划 + 循环依赖检测）
* 仅抽取本次 BFS 标记为受影响（`dist[v] >= 0`）的节点构成**受影响子图**。
* 计算子图中每个节点对**同在子图内的底层库**的依赖数（`sub_out_degree[v]`，若开启 `prune_dev` 则忽略 `DEV` 边）。
* 将所有 `sub_out_degree == 0` 的节点（最底层的漏洞源）入队。
* 每次出队 `u`，将其按层级加入修复顺序表；遍历 `u` 的逆边 `(u -> v)`，若 `v` 在子图中则令 `sub_out_degree[v]--`，归零则入队。
* **环路告警**：若最终出队节点总数小于受影响子图节点总数，判定存在**循环依赖**，将剩余 `sub_out_degree > 0` 的节点标记为环路异常节点返回前端标红提示。

#### 算法 5：Top-K 风险枢纽排行（手写快速排序）与“模拟止血”推演
* **枢纽度计算**：针对受影响子图中所有中间层节点（`dist[v] >= 1`），统计以 `v` 为起点沿逆邻接表可达的下游节点总数 `fanout[v]`（即阻断 `v` 潜在可影响的下游规模）。
* 使用手写的**快速排序（Quicksort）**按 `fanout[v]` 降序排列，输出 Top-K 风险枢纽清单。
* **模拟修复（止血推演）**：前端点击某个枢纽节点 `h` 的“模拟修复”按钮后，将该节点加入 `blocked_flags` 重新执行算法 2（逆向 BFS），对比修复前后的受影响总数，实时返回**已保护节点列表**与**风险削减百分比**：
  $$\text{RiskReduction} = \frac{N_{before} - N_{after}}{N_{before}} \times 100\%$$

#### 算法 6：数据结构性能对比实验模块（Benchmark）
* 在内存中生成指定节点规模 $V \in \{1000, 5000, 10000, 20000, 50000\}$（边数约 $4V \sim 5V$）的幂律分布合成有向无环图：
  * **空间对比**：记录双索引邻接表实际分配的字节数，对比稠密邻接矩阵理论/实测占用字节数（$V^2 \times \text{sizeof(uint8\_t)}$，超内存阈值时按理论值标注防止崩溃）。
  * **时间对比**：对比“正向邻接表全图反复扫描查找上游”与“逆邻接表 BFS 追踪”的微秒级耗时（`std::chrono::high_resolution_clock`），输出结构化数据供前端 ECharts 绘图。

---

## 5. 前后端 RESTful API 接口规范

所有业务接口均以 `/api` 为前缀，返回统一 JSON 包裹格式：`{ "code": 200, "msg": "ok", "data": { ... } }`。

### 5.1 接口清单

| 模块 | 方法与路径 | 权限 | 请求参数 / Body | 响应核心内容 |
| :--- | :--- | :--- | :--- | :--- |
| **认证** | `POST /api/auth/login` | 公开 | `{ username, password }` | `{ token, username, role }` |
| **数据集** | `GET /api/datasets` | 登录 | 无 | 可用数据集列表（`demo` / `real`）及各自点/边数 |
| **资产** | `GET /api/components` | 登录 | `?dataset=demo&q=&page=1&size=20` | 分页组件列表、关联 CVE 与入度/出度 |
| **资产** | `POST /api/components` | `ADMIN` | `{ dataset, name, version, ecosystem }` | 新增组件并同步插入内存图 |
| **资产** | `DELETE /api/components/:id` | `ADMIN` | 路径参数 `id` | 删除组件并触发内存图重载 |
| **资产** | `POST /api/import/csv` | `ADMIN` | `multipart/form-data`（nodes/edges/vulns CSV） | 批量导入数据库并重建内存图，返回建图耗时与哈希冲突率 |
| **漏洞** | `GET /api/vulnerabilities` | 登录 | `?dataset=demo&q=` | CVE 列表（供前端搜索下拉框联想） |
| **漏洞** | `POST /api/vulnerabilities` | `ADMIN` | `{ dataset, cve_id, component_id, cvss_score, severity, description }` | 新增漏洞情报 |
| **图谱** | `GET /api/graph/global` | 登录 | `?dataset=demo` | 全量节点（含 `in_degree`）与边（含 `is_runtime`），供全局图谱渲染 |
| **核心分析** | `POST /api/analyze/propagate` | 登录 | `{ dataset, query_type: "cve"\|"component", query_value, prune_dev: true, blocked_ids: [] }` | 完整追踪结果（详见 5.2 节 JSON 结构），并自动写入 `scan_records` |
| **最短路径** | `GET /api/analyze/path` | 登录 | `?dataset=demo&target_id=12` | 返回从漏洞源到 `target_id` 的最短路径节点 ID 与边 ID 列表 |
| **导出** | `GET /api/analyze/export` | 登录 | `?scan_id=5` | 下载本次受影响资产明细 `impact_report.csv` |
| **历史** | `GET /api/scans` | 登录 | `?dataset=demo` | 历史扫描记录列表（`ADMIN` 看全部，`ANALYST` 看本人） |
| **压测** | `POST /api/benchmark/run` | `ADMIN` | `{ scales: [1000, 5000, 10000, 50000] }` | 各规模下邻接矩阵 vs. 邻接表内存与耗时对比数组 |

### 5.2 核心追踪接口 (`POST /api/analyze/propagate`) 响应示例

为直接驱动前端浅色图谱的染色、聚光灯与粒子流特效，后端返回如下结构：

```json
{
  "code": 200,
  "data": {
    "scan_id": 15,
    "summary": {
      "target_label": "CVE-2021-44228 (log4j-core@2.14.1)",
      "direct_cnt": 5,
      "trans_cnt": 13,
      "pruned_cnt": 11,
      "max_depth": 4,
      "vpss_score": 8.42,
      "baseline_affected_cnt": 18,
      "risk_reduction_pct": 66.7
    },
    "nodes": [
      {
        "id": 102,
        "label": "log4j-core@2.14.1",
        "in_degree": 15,
        "depth": 0,
        "status": "SOURCE",
        "parent_id": -1,
        "is_blocked": false
      },
      {
        "id": 205,
        "label": "pay-gateway@3.1",
        "in_degree": 0,
        "depth": 2,
        "status": "TRANSITIVE",
        "parent_id": 118,
        "is_blocked": false
      }
    ],
    "links": [
      {
        "source": 102,
        "target": 118,
        "is_runtime": true,
        "is_propagation_edge": true,
        "is_pruned": false
      }
    ],
    "remediation_plan": {
      "has_cycle": false,
      "cycle_nodes": [],
      "topo_levels": [
        { "step": 1, "nodes": ["log4j-core@2.14.1"] },
        { "step": 2, "nodes": ["company-auth-sdk@2.0", "log-wrapper@1.2"] },
        { "step": 3, "nodes": ["pay-gateway@3.1", "order-service@2.4"] }
      ]
    },
    "top_k_hubs": [
      { "id": 118, "label": "company-auth-sdk@2.0", "downstream_cnt": 12, "estimated_reduction_pct": 66.7 },
      { "id": 124, "label": "rpc-common@1.5", "downstream_cnt": 5, "estimated_reduction_pct": 27.8 }
    ]
  }
}
```

---

## 6. 白色极简前端可视化与页面交互规范（类 Obsidian 浅色模式）

### 6.1 浅色主题配色与图谱 5 大交互机制（基于 `force-graph`）

1. **白色极简浅色配色规范**：
   * **整体界面**：页面主背景 `#f8fafc`（极浅冷白），卡片与导航栏纯白 `#ffffff`，细边框 `#e2e8f0`，主文字深石板灰 `#1e293b`，次要文字 `#64748b`，品牌主强调色 `#2563eb`（清爽科技蓝）。
   * **图谱画布**：纯白 `#ffffff`（可配极淡点阵网格 `#e2e8f0`），普通安全节点 `#cbd5e1`（浅冷灰），普通边 `#e2e8f0`；漏洞源（`depth == 0`）：`#dc2626`（警示深红）；1 跳直接受害者：`#ea580c`（亮橙红）；2 跳及以上间接受害者：`#d97706`（琥珀金）；模拟修复后变安全节点：`#16a34a`（清新翠绿）；被剪枝的 `DEV` 边：`#94a3b8` 浅灰虚线。
   * **截图友好性**：白底高对比度配色不仅在网页上清爽现代，**直接截图放进白色背景的课程设计 Word 报告和答辩 PPT 里也极其自然协调**。
2. **全局图 / 局部图切换 + 跳数滑块**：
   * 默认载入当前数据集的**全局生态图谱**；触发漏洞追踪后，支持一键切换为**“仅显示受影响局部子图”**，并通过 `Depth (1~5 跳)` 滑块动态展开/收起外围波及层。
3. **聚光灯聚焦与粒子流特效（Focus & Dimming）**：
   * 鼠标悬停或点击任意受影响节点时，无关节点和连线透明度自动压暗至 `0.15`；从漏洞源指向该节点的**最短依赖链**高亮为深红粗线（`#dc2626`），并开启 `force-graph` 的 `linkDirectionalParticles(4)` 红色光点流动特效，直观呈现漏洞沿链条传导的方向。
4. **语义缩放隐藏标签（LOD）**：
   * 节点半径按 `Math.sqrt(in_degree + 1) * 3.5` 动态缩放，底层核心大库自然呈现为显眼的中心节点。
   * 缩放比例 `globalScale < 1.5` 时自动隐藏普通节点文字，仅显示漏洞源、悬停节点及当前选中最短路径上的组件名（文字采用 `#0f172a` 搭配白色描边保证清晰可读），彻底杜绝 2,000 节点下的文字糊成一团。
5. **右上角白色毛玻璃浮动控制面板**：
   * 仿 Obsidian 浅色模式风格（`background: rgba(255, 255, 255, 0.88); backdrop-filter: blur(8px); border: 1px solid #e2e8f0; box-shadow: 0 4px 12px rgba(15, 23, 42, 0.06);`），内置可折叠控件：**“仅看生产依赖 (剪枝 DEV)”**开关、**“隐藏安全节点”**开关、**“传播跳数深度”**滑块、**“重置模拟修复”**按钮及**“导出整改 CSV”**按钮。

### 6.2 平台 4 大核心页面规划

1. **交互式漏洞传播图谱页（首页/核心亮点）**：
   * 顶部操作栏：数据集切换下拉框（`精简演示集` / `真实开源集`）+ 切换式搜索下拉框（支持**按 CVE 编号查询**或**按组件名@版本查询**）+“开始追踪”按钮。
   * 顶部指标卡（白色轻阴影卡片）：直接受影响数、间接受影响数、剪枝消除误报数、最大深度、VPSS 综合评分。
   * 中央全屏纯白 `force-graph` 画布 + 右上角白色毛玻璃浮动筛选面板 + 点击节点后右侧滑出的“最短依赖链详情抽屉”。
2. **修复规划与“模拟止血”推演页**：
   * 左侧：**拓扑排序自底向上升级时间轴**（若检测到循环依赖，顶部弹出浅红底深红字的告警横幅并列出环路节点）。
   * 右侧：ECharts（浅色主题）**Top-K 风险枢纽柱状图**，每条枢纽旁提供**“模拟修复”开关**；点击后实时携带 `blocked_ids` 调用后端重跑 BFS，同步更新风险削减百分比并支持跳转回图谱查看变绿节点。
3. **SBOM 资产、漏洞与审计管理页（展示数据库 CRUD）**：
   * 三个子 Tab：组件管理（分页搜索、新增、删除、CSV 批量导入）、漏洞管理（CVE 录入与关联）、历史扫描审计日志（对比不同次查询与剪枝前后结果）。
   * 权限控制：普通 `ANALYST` 角色隐藏/禁用写操作按钮，体现网安角色隔离。
4. **数据结构性能对比实验室（专攻课程实验报告）**：
   * 选择测试节点规模（1k / 5k / 10k / 50k），一键触发 C++ 后端压测。
   * 使用 ECharts（浅色白底主题）并排绘制两张图表：**内存占用对比图（邻接矩阵 vs. 双索引邻接表）**、**查询耗时对比折线图（正向全图扫描 vs. 逆邻接表 BFS）**，支持一键下载高清白底 PNG 直接插入实验报告。

---

## 7. 测试数据规范与三套数据集方案

### 7.1 统一 CSV 输入格式

所有外部数据经 Python 脚本清洗后，统一为以下 3 个无复杂嵌套的纯文本 CSV 文件，供平台一键导入或 C++ 引擎直接读取：

* **`nodes.csv`**：`id,name,version,ecosystem`
  ```csv
  1,log4j-core,2.14.1,Maven
  2,company-auth-sdk,2.0.0,Maven
  3,pay-gateway,3.1.0,Maven
  ```
* **`edges.csv`**：`src_id,dst_id,dep_scope`（含义：`src_id` 依赖 `dst_id`）
  ```csv
  2,1,RUNTIME
  3,2,RUNTIME
  4,1,DEV
  ```
* **`vulns.csv`**：`cve_id,component_id,cvss_score,severity,description`
  ```csv
  CVE-2021-44228,1,10.0,CRITICAL,Apache Log4j2 JNDI 远程代码执行漏洞
  ```

### 7.2 三套内置数据集规划

| 数据集名称 | 规模 | 生成/获取方式 | 核心用途 |
| :--- | :--- | :--- | :--- |
| **1. 精简答辩演示集 (`demo`)** | ~40 节点 / ~65 边 | Python 脚本构造（高度还原 Log4j2 与 OpenSSL 企业微生态） | 答辩主演示：包含清晰的 1~4 跳链、6~8 条 `DEV` 边用于演示剪枝、2 个明显风险枢纽用于演示模拟止血，以及 1 个可选环路用例用于演示拓扑排序告警 |
| **2. 真实开源生态集 (`real`)** | 800~2,000 节点 | Python 脚本解析本地 `apt` 依赖或拼装开源项目锁文件（`Cargo.lock` / `package-lock.json`）+ 挂载真实 OSV/CVE 漏洞 | 证明系统处理大规模真实数据的能力与类 Obsidian 浅色渲染流畅度 |
| **3. 合成压测梯度集 (内存动态生成)** | 1k / 5k / 10k / 50k 节点 | C++ 后端压测模块内嵌幂律分布 DAG 生成器 | 专供“性能对比实验室”采集时空复杂度曲线，满足大纲实验分析要求 |

---

## 8. 推荐开发实施顺序与验收清单

建议按以下 4 个里程碑逐步构建与自测，避免前后端联调时一次性排错困难：

1. **里程碑 1（数据层与核心图引擎）**：执行 `sql/schema.sql` 建表并预置默认管理员账号（`admin / admin123`）与分析员账号（`analyst / 123456`）；编写 Python 脚本生成 `demo_set` 与 `real_set` CSV；完成 `graph_engine.h/.cpp` 全部手写数据结构并通过单元测试（验证 BFS 跳数、最短路径、`DEV` 剪枝、拓扑排序环检测与模拟修复结果无误）。
2. **里程碑 2（C++ HTTP 服务与数据库打通）**：完成 `db_manager` 与 `main.cpp`，打通“启动加载数据库 -> 构建内存图 -> REST API 响应 JSON -> 扫描记录写库”的完整链路。
3. **里程碑 3（白色极简前端可视化与业务页面）**：搭建 `index.html` 与 `light_theme.css`，重点调优 `force-graph` 的纯白画布高对比度配色、聚光灯压暗、最短路径红色粒子流与右上角白色毛玻璃浮动筛选面板；对接 ECharts 浅色主题完成枢纽柱状图与性能压测折线图。
4. **里程碑 4（端到端演练与内存检查）**：完整走通“登录 -> 切换数据集 -> 搜 `CVE-2021-44228` -> 开启/关闭 `DEV` 剪枝对比 -> 点击 `pay-gateway` 看最短路径红线 -> 点击 `company-auth-sdk` 模拟止血 -> 导出 `impact_report.csv` -> 跑性能压测出折线图”全流程，确认无内存泄漏与界面报错。