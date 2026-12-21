# VulnRipple · 软件供应链漏洞传播可视化分析平台

![Language](https://img.shields.io/badge/C%2B%2B-17-00599C?logo=cplusplus)
![Database](https://img.shields.io/badge/MySQL-8.0%2F9.x-4479A1?logo=mysql&logoColor=white)
![Frontend](https://img.shields.io/badge/Frontend-Vue%203%20%2B%20force--graph%20%2B%20ECharts-2563EB)
![License](https://img.shields.io/badge/License-MIT-16A34A)

**VulnRipple** 是一个轻量级、高性能的**软件成分分析（SCA）与供应链漏洞波及追踪平台**。系统将多源工程依赖清单（SBOM / Lockfiles）与真实漏洞情报持久化存储在关系型数据库（MySQL）中，并在 C/C++ 后端构建**手写链地址哈希表与正/逆双索引邻接表内存有向图**，实现微秒级多源逆向 BFS 波及追踪、生产/开发依赖（`RUNTIME` / `DEV`）双路径可达性剪枝、最短暴露链还原、VPSS 动态传播评分与自底向上拓扑修复规划，配合**类 Obsidian 白色极简前端**完成全流程交互可视化。

---

## 核心特性

- **多生态真实项目锁文件原生接入**
  - 纯 C++ 原生解析 **`package-lock.json`（npm v1 / v2 / v3，支持 `@scope` 作用域包与嵌套 `node_modules` 版本消解）**、**`Cargo.lock`（Rust 同名多版本依赖消解）**、**`CycloneDX JSON`（1.4 ~ 1.6 标准 SBOM，自动识别 `purl` 生态）** 以及标准三表 CSV（`nodes.csv` / `edges.csv` / `vulns.csv`），支持拖拽上传直接建图。
- **OSV.dev 真实漏洞情报一键同步**
  - 基于 Windows 原生 `WinHTTP`（零第三方 OpenSSL 配置依赖）批量对接 `https://api.osv.dev/v1/querybatch`，自动拉取真实 `CVE-*` / `GHSA-*` 编号、内置 FIRST.org 标准 **CVSS v3.0 / v3.1 向量计分器**、提取建议安全升级版本（`fixed_version`），并幂等持久化缓存至 MySQL，离线环境下亦可独立运行。
- **手写高性能 C/C++ 内存有向图引擎（`graph_engine`）**
  - 核心图结构与算法完全手写并独立隔离（不依赖 `std::unordered_map`、`std::queue`、`std::sort` 等黑盒容器）：
    - **DJB2 链地址法双哈希表**（`10007` 质数桶，实时监控哈希冲突次数与平均链长）
    - **正/逆双索引邻接表**（`dep_head` 正向查组件 BOM，`rev_head` 逆向 $O(V+E)$ 追踪下游受害面）
    - **多源逆向 BFS 与双路径严谨 `DEV` 剪枝**（精确计算净消除误报组件数 $|V_{\text{all}}| - |V_{\text{prod}}|$，避免 `RUNTIME + DEV` 双路径误判）
    - **VPSS 动态传播影响评分模型**（耦合传播广度因子 `PBF` 与传播深度因子 `PDF`）
    - **Kahn 自底向上分层修复规划 + 双向度数剥离环路定位**（精准剥离局部循环依赖，不误伤环路上方的无辜业务服务，并作为“协同升级批次”续排完整升级顺序）
    - **手写原地快速排序（Quicksort）** 识别 Top-K 高危传播枢纽
- **类 Obsidian 白色极简可视化工作台（纯本地离线静态托管）**
  - `Vue 3`、`force-graph`（Canvas 2D）、`ECharts 5` 全部内置于 `frontend/vendor/` 由 C++ 后端直接静态托管，断网/内网环境秒开不白屏。
  - 支持节点按入度自适应缩放、悬停/点击**聚光灯压暗**、最短暴露链**红色定向粒子流**、千级节点 **LOD 语义缩放标签隐藏**、UTF-8 BOM 整改报告 CSV 导出与基准图表白底高清 PNG 导出。
- **第三范式关系数据库与 RBAC 权限隔离**
  - MySQL 6 张 3NF 关系表（主外键级联约束 + 批量事务入库），严格区分 `ADMIN`（全权限管理、锁文件导入、OSV 同步）与 `ANALYST`（只读分析与个人扫描审计隔离）。

---

## 系统架构

```mermaid
flowchart LR
    subgraph Frontend["前端可视化工作台 (本地离线托管)"]
        UI1["漏洞传播图谱 (force-graph)"]
        UI2["拓扑修复规划 & Top-K 枢纽 (ECharts)"]
        UI3["多项目 SBOM 资产与情报中心"]
        UI4["图引擎时空性能基准实验室"]
    end

    subgraph Backend["C++17 一体化后端服务"]
        API["RESTful API & RBAC (cpp-httplib)"]
        GE["手写核心图计算引擎 (graph_engine)"]
        SP["多格式 SBOM 解析器 (sbom_parser)"]
        OSV["OSV.dev 批量匹配器 (WinHTTP)"]
        DBM["MySQL 持久化同步层 (db_manager)"]
    end

    subgraph Storage["外部数据与情报源"]
        MYSQL[("MySQL 8.0 / 9.x\n6 张 3NF 核心表")]
        OSVAPI(("OSV.dev API\napi.osv.dev"))
    end

    Frontend <-->|"REST JSON / CSV"| API
    API --> GE
    API --> SP
    API --> OSV
    API --> DBM
    DBM <-->|"libmysql C API"| MYSQL
    DBM -->|"构建/刷新按项目隔离的内存图"| GE
    OSV <-->|"HTTPS POST /v1/querybatch"| OSVAPI
```

---

## 目录结构

```text
VulnRipple/
├── CMakeLists.txt                  # MSVC x64 C++17 构建与 CTest 测试配置
├── build_and_run.bat               # Windows 一键编译、拷贝运行库并启动服务脚本
├── config.json                     # 默认服务与数据库连接配置模板
├── sql/
│   └── schema.sql                  # MySQL 6 张第三范式核心表与初始 RBAC 账号
├── scripts/
│   └── generate_datasets.py        # 确定性生成精简演示集、真实生态切片集与样本锁文件
├── data/
│   ├── demo_set/                   # 精简企业微服务集 (42 节点 / 68 边 / 含 DEV 边、双路径、枢纽与环路)
│   ├── real_set/                   # 真实开源生态切片集 (900 节点 / 2100 边 / 18 条真实 CVE)
│   └── samples/                    # 供上传测试的 package-lock.json / Cargo.lock / CycloneDX 样本
├── backend/
│   ├── third_party/                # 单头文件依赖: httplib.h, json.hpp
│   ├── src/
│   │   ├── graph_engine.h/.cpp     # 【核心】手写哈希表、双邻接表、逆向 BFS、VPSS、Kahn 环剥离、快排与压测
│   │   ├── sbom_parser.h/.cpp      # npm / Cargo / CycloneDX / CSV 多格式解析与去重构建器
│   │   ├── osv_client.h/.cpp       # WinHTTP OSV.dev 批量漏洞查询与 CVSS v3 向量计分器
│   │   ├── db_manager.h/.cpp       # MySQL C API 事务入库、CRUD 与内存图同步加载
│   │   ├── auth_util.h             # FIPS 180-4 SHA-256 加盐摘要与会话令牌管理
│   │   ├── api_server.h/.cpp       # 21 个 RESTful API 路由、RBAC 鉴权与跨用户扫描隔离
│   │   └── main.cpp                # 服务启动入口（自动建库建表与空库种子初始化）
│   └── tests/
│       ├── test_graph_engine.cpp   # 图引擎核心数据结构与算法边界单元测试
│       ├── test_sbom_and_osv.cpp   # 鉴权、多格式锁文件解析与 OSV 协议单元测试
│       └── test_db_and_api.cpp     # MySQL 实库事务、UTF-8 转义与 HTTP/RBAC 集成测试
└── frontend/
    ├── index.html                  # 主界面入口（登录遮罩 + 侧边导航 + 四大业务视图）
    ├── vendor/                     # 本地托管 Vue 3、force-graph、ECharts 生产构建包
    ├── css/light_theme.css         # 白色极简浅色主题与毛玻璃浮动控制面板样式
    └── js/
        ├── app.js                  # Vue 3 状态管理、拖拽上传与 API 交互逻辑
        ├── graph_view.js           # force-graph 浅色点阵画布、聚光灯、粒子流与 LOD 标签渲染
        └── charts_view.js          # ECharts Top-K 枢纽图、性能压测双图表与白底高清 PNG 导出
```

---

## 核心算法模型简述

### 1. 双路径严谨 `DEV` 剪枝统计
给定漏洞源集合 $S$，分别在全量逆边与仅生产逆边（`is_runtime == 1`）上执行多源逆向 BFS，记受影响节点集合（`dist >= 1`）分别为 $V_{\text{all}}$ 与 $V_{\text{prod}}$，则净消除误报组件数为：

$$\text{pruned\_cnt} = |V_{\text{all}}| - |V_{\text{prod}}|$$

当某组件同时存在 1 跳 `DEV` 路径和 2 跳 `RUNTIME` 路径时，开启剪枝后它仍以 `dist = 2` 留在 $V_{\text{prod}}$ 中，不会被误计为已消除误报，而其 `DEV` 逆边在图谱中以浅灰虚线标注拦截状态。

### 2. VPSS 动态传播影响评分
结合直接波及数 $N_{\text{direct}}$、间接波及数 $N_{\text{trans}}$、项目总组件数 $N_{\text{total}}$、最大传播跳数 $L_{\max}$ 与平均跳数 $L_{\text{avg}}$（参数 $\gamma = 50, w_1 = 1.0, w_2 = 0.6, L_{\text{norm}} = 10, k = 2.0$）：

$$PBF = \ln\left(1 + \gamma \cdot \frac{w_1 N_{\text{direct}} + w_2 N_{\text{trans}}}{N_{\text{total}}}\right), \quad PDF = 1 + \frac{L_{\max} + L_{\text{avg}}}{2 \cdot L_{\text{norm}}}$$

$$VPSS = 10 \times \left(1 - e^{-\frac{PBF \cdot PDF}{k}}\right) \in [0, 10]$$

### 3. Kahn 自底向上修复规划与双向度数剥离环路定位
在受影响子图上按底层依赖出度 `sub_out_degree == 0` 分波次输出升级顺序；当真实锁文件存在局部循环依赖导致队列提前排空时，在未排出子集上反向运行 `rem_in_degree == 0` 队列剥离挂在环路上方的正常业务组件，从而精准锁定真环节点集合 `cycle_nodes`，并将最底层环路打包为“协同升级批次”解锁后续上层业务服务的完整升级路径。

---

## 快速开始（Windows）

### 1. 环境前置要求
- **Visual Studio 2022 / 2026**（勾选“使用 C++ 的桌面开发”，含 MSVC x64 与内置 CMake）
- **MySQL Server 8.0 / 9.x**（含 `include/mysql.h` 与 `lib/libmysql.lib`，确保本机 MySQL 服务已启动）
- **Python 3**（仅在需要重新运行 `scripts/generate_datasets.py` 生成离线数据集时使用，运行时不依赖 Python）

### 2. 配置数据库连接
复制根目录下的 `config.json` 为 **`config.local.json`**（该文件已被 `.gitignore` 忽略，防止本地密码提交到版本库），填入本机 MySQL 连接信息：

```json
{
  "mysql": {
    "host": "127.0.0.1",
    "port": 3306,
    "user": "root",
    "password": "你的本机MySQL密码",
    "database": "ssc_vuln_platform"
  },
  "server": {
    "host": "127.0.0.1",
    "port": 8080,
    "frontend_dir": "frontend",
    "data_dir": "data",
    "schema_file": "sql/schema.sql"
  }
}
```

> 首次启动时，后端会自动创建 `ssc_vuln_platform` 数据库与 6 张表，并自动将 `data/demo_set` 与 `data/real_set` 批量导入数据库及内存图引擎，无需手动执行 SQL。

### 3. 一键编译并启动
直接双击或在终端执行：

```bat
build_and_run.bat
```

脚本会自动定位本机 Visual Studio 环境完成 Release 构建、拷贝 MySQL 运行时 DLL、启动后端服务并打开浏览器访问 `http://127.0.0.1:8080`。

#### 默认内置演示账号

| 角色 | 用户名 | 密码 | 权限范围 |
| :--- | :--- | :--- | :--- |
| **管理员 (`ADMIN`)** | `admin` | `admin123` | 项目锁文件导入、OSV 漏洞同步、组件/依赖边/漏洞增删改查、全量扫描审计与基准测试 |
| **安全分析员 (`ANALYST`)** | `analyst` | `123456` | 只读图谱波及追踪、拓扑修复规划、个人扫描历史查看与整改报告导出 |

### 4. 手动构建与运行全套测试

在加载了 `VsDevCmd.bat -arch=x64` 的终端中执行：

```bat
cmake -B build -S .
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

---

## RESTful API 概览

所有 JSON 接口统一返回 `{ "code": 200, "msg": "ok", "data": ... }`，受保护接口通过 `Authorization: Bearer <token>` 鉴权：

| 模块 | 方法与路径 | 权限 | 说明 |
| :--- | :--- | :--- | :--- |
| **认证** | `POST /api/auth/login` / `GET /api/auth/me` | 公开 / 登录 | 登录签发会话令牌与获取当前角色信息 |
| **多项目管理** | `GET /api/projects` / `POST /api/projects/import` / `DELETE /api/projects/:key` | 登录 / `ADMIN` | 查询项目与哈希统计、上传 `package-lock.json` / `Cargo.lock` / `CycloneDX` / `CSV` 建图、级联删除项目 |
| **情报同步** | `POST /api/projects/:key/sync-osv` | `ADMIN` | 批量请求 OSV.dev 匹配项目组件真实 CVE、CVSS 与 `fixed_version` |
| **组件与依赖边** | `GET\|POST\|DELETE /api/components` & `/api/dependencies` | 登录 / `ADMIN` | 组件资产与 `RUNTIME`/`DEV` 有向依赖边分页检索及增删（自动同步内存图） |
| **漏洞情报** | `GET\|POST\|DELETE /api/vulnerabilities` | 登录 / `ADMIN` | 项目关联漏洞列表检索与手动录入/删除 |
| **图谱与传播追踪** | `GET /api/graph/global` / `POST /api/analyze/propagate` | 登录 | 获取全局生态图谱；执行多源逆向 BFS、剪枝对比、VPSS、Kahn 修复规划与 Top-K 枢纽计算 |
| **路径与报告导出** | `GET /api/analyze/path` / `GET /api/analyze/export` / `GET /api/scans` | 登录（按用户隔离） | 最短暴露链还原、导出带 UTF-8 BOM 的整改 CSV 报告、查看历史审计记录 |
| **性能基准实验** | `POST /api/benchmark/run` | 登录 | 动态生成 1k ~ 50k 幂律合成 DAG，实测双邻接表 vs 邻接矩阵内存与正/逆向追踪微秒级耗时 |

---

## 开源许可

本项目基于 [MIT License](LICENSE) 开源。
