#pragma once

#include <string>
#include <vector>

// 核心图引擎常量定义（UTF-8 无 BOM）
#define MAX_NAME_LEN 128
#define MAX_VER_LEN  64
#define MAX_ECO_LEN  32
#define HASH_BUCKETS 10007

// 单向链表边节点：用于正向依赖表(dep_head)与逆向传播表(rev_head)
struct EdgeNode {
    int target_idx;
    int edge_db_id;
    int is_runtime; // 1 = RUNTIME, 0 = DEV
    EdgeNode* next;
};

// 组件挂载的漏洞链表节点
struct VulnNode {
    int vuln_db_id;
    char cve_id[64];
    double cvss_score;
    char severity[16];
    char fixed_version[64];
    VulnNode* next;
};

// 有向图顶点（对应数据库中的一个组件版本）
struct ComponentVertex {
    int db_id;
    int graph_idx;
    char name[MAX_NAME_LEN];
    char version[MAX_VER_LEN];
    char ecosystem[MAX_ECO_LEN];
    int in_degree;      // 逆边数：被其他组件依赖的次数（扇入）
    int out_degree;     // 正边数：依赖外部组件的次数（扇出）
    VulnNode* vuln_head;
    EdgeNode* dep_head; // 正向邻接表：src -> dst（我依赖谁）
    EdgeNode* rev_head; // 逆向邻接表：dst -> src（谁依赖我 / 漏洞传播方向）
};

// 链地址法哈希表节点
struct HashEntry {
    char key[256];
    int graph_idx;
    HashEntry* next;
};

// 手写动态数组循环队列：供逆向 BFS 与 Kahn 拓扑排序复用
struct IntQueue {
    int* data;
    int front;
    int rear;
    int count;
    int capacity;
};

// 单个项目对应的内存双索引有向图实例
struct DependencyGraph {
    ComponentVertex* vertices;
    int num_vertices;
    int capacity;
    int num_edges;
    long long hash_insertions;
    long long hash_collisions;
    HashEntry* key_table[HASH_BUCKETS]; // "name@version" -> graph_idx
    HashEntry* id_table[HASH_BUCKETS];  // db_id 字符串 -> graph_idx
};

// 边界输出结构体（仅用于向 REST API 层返回结果）
struct PropagationNodeResult {
    int db_id;
    int graph_idx;
    int depth;
    int parent_db_id;
    const char* status; // "SOURCE" | "DIRECT" | "TRANSITIVE" | "SAFE"
};

struct PropagationEdgeResult {
    int edge_db_id;
    int source_db_id; // 底层被依赖组件 (dst_db_id)，漏洞传播起点
    int target_db_id; // 上游依赖方组件 (src_db_id)，漏洞波及终点
    bool is_runtime;
    bool is_propagation_edge;
    bool is_pruned;
};

struct TopoStepItem {
    int db_id;
    std::string label;
    std::string fixed_version;
};

struct TopoLevel {
    int step;
    bool is_cycle_group;
    std::vector<TopoStepItem> nodes;
};

struct HubItem {
    int db_id;
    std::string label;
    int depth;
    int downstream_cnt;
    double impact_share_pct;
};

struct PropagationReport {
    std::string target_label;
    int direct_cnt;
    int trans_cnt;
    int pruned_cnt;
    int max_depth;
    double avg_depth;
    double vpss_score;
    std::vector<PropagationNodeResult> nodes;
    std::vector<PropagationEdgeResult> links;
    bool has_cycle;
    std::vector<std::string> cycle_nodes;
    std::vector<TopoLevel> topo_levels;
    std::vector<HubItem> top_k_hubs;
};

struct BenchmarkPoint {
    int scale_v;
    int scale_e;
    long long adj_list_bytes;
    long long adj_matrix_bytes;
    double forward_scan_us;
    double reverse_bfs_us;
};

// 图生命周期与构建接口
DependencyGraph* graph_create(int init_capacity = 64);
void graph_destroy(DependencyGraph* g);
int graph_add_vertex(DependencyGraph* g, int db_id, const char* name, const char* version, const char* ecosystem);
bool graph_add_edge(DependencyGraph* g, int edge_db_id, int src_db_id, int dst_db_id, bool is_runtime);
void graph_add_vuln(DependencyGraph* g, int vuln_db_id, int comp_db_id, const char* cve_id, double cvss, const char* severity, const char* fixed_ver);

// 哈希查找与统计接口
int graph_find_by_key(const DependencyGraph* g, const char* name_at_ver);
int graph_find_by_db_id(const DependencyGraph* g, int db_id);
double graph_avg_bucket_len(const DependencyGraph* g);

// 核心图算法接口
bool graph_analyze_propagation(
    const DependencyGraph* g,
    const char* query_type,
    const char* query_value,
    bool prune_dev,
    int top_k,
    PropagationReport* out_report,
    std::string* err_msg
);
std::vector<int> graph_reconstruct_shortest_path(const PropagationReport& report, int target_db_id);
std::vector<BenchmarkPoint> graph_run_benchmarks(const std::vector<int>& scales);
