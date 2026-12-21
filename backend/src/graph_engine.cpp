#include "graph_engine.h"

#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>

// ============================================================================
// 一、基础工具函数与手写循环队列 IntQueue
// ============================================================================

// 安全字符串拷贝：保证目标缓冲区以 '\0' 结尾，避免越界
static void safe_copy_str(char* dst, size_t dst_size, const char* src) {
    if (!dst || dst_size == 0) return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t len = std::strlen(src);
    if (len >= dst_size) len = dst_size - 1;
    std::memcpy(dst, src, len);
    dst[len] = '\0';
}

// 大小写不敏感字符串比较（用于 CVE 编号匹配）
static bool str_equals_nocase(const char* a, const char* b) {
    if (!a || !b) return false;
    while (*a && *b) {
        unsigned char ca = static_cast<unsigned char>(*a);
        unsigned char cb = static_cast<unsigned char>(*b);
        if (ca >= 'A' && ca <= 'Z') ca = static_cast<unsigned char>(ca + 32);
        if (cb >= 'A' && cb <= 'Z') cb = static_cast<unsigned char>(cb + 32);
        if (ca != cb) return false;
        ++a;
        ++b;
    }
    return *a == '\0' && *b == '\0';
}

// DJB2 字符串哈希函数：将 "name@version" 或 db_id 映射到 [0, HASH_BUCKETS)
static unsigned int djb2_hash(const char* str) {
    unsigned long hash = 5381;
    unsigned char c;
    while ((c = static_cast<unsigned char>(*str++)) != 0) {
        hash = ((hash << 5) + hash) + c; // hash * 33 + c
    }
    return static_cast<unsigned int>(hash % HASH_BUCKETS);
}

// 向指定链地址法哈希桶执行头插
static void hash_table_insert(
    HashEntry* table[HASH_BUCKETS],
    const char* key,
    int graph_idx,
    long long* insertions,
    long long* collisions
) {
    unsigned int bucket = djb2_hash(key);
    if (table[bucket] != nullptr) {
        (*collisions)++;
    }
    HashEntry* entry = static_cast<HashEntry*>(std::malloc(sizeof(HashEntry)));
    if (!entry) return;
    safe_copy_str(entry->key, sizeof(entry->key), key);
    entry->graph_idx = graph_idx;
    entry->next = table[bucket];
    table[bucket] = entry;
    (*insertions)++;
}

// 在指定链地址法哈希桶中按键查找 graph_idx，未找到返回 -1
static int hash_table_find(HashEntry* const table[HASH_BUCKETS], const char* key) {
    if (!key) return -1;
    unsigned int bucket = djb2_hash(key);
    HashEntry* cur = table[bucket];
    while (cur != nullptr) {
        if (std::strcmp(cur->key, key) == 0) {
            return cur->graph_idx;
        }
        cur = cur->next;
    }
    return -1;
}

// 释放单个哈希表的所有冲突链表节点
static void hash_table_free(HashEntry* table[HASH_BUCKETS]) {
    for (int i = 0; i < HASH_BUCKETS; ++i) {
        HashEntry* cur = table[i];
        while (cur != nullptr) {
            HashEntry* next = cur->next;
            std::free(cur);
            cur = next;
        }
        table[i] = nullptr;
    }
}

// 初始化手写循环队列
static bool queue_init(IntQueue* q, int capacity) {
    if (capacity < 4) capacity = 4;
    q->data = static_cast<int*>(std::malloc(sizeof(int) * static_cast<size_t>(capacity)));
    if (!q->data) {
        q->capacity = 0;
        q->front = q->rear = q->count = 0;
        return false;
    }
    q->front = 0;
    q->rear = 0;
    q->count = 0;
    q->capacity = capacity;
    return true;
}

static void queue_free(IntQueue* q) {
    if (q->data) {
        std::free(q->data);
        q->data = nullptr;
    }
    q->front = q->rear = q->count = q->capacity = 0;
}

static void queue_reset(IntQueue* q) {
    q->front = 0;
    q->rear = 0;
    q->count = 0;
}

static bool queue_is_empty(const IntQueue* q) {
    return q->count == 0;
}

static bool queue_enqueue(IntQueue* q, int value) {
    if (q->count >= q->capacity) {
        return false;
    }
    q->data[q->rear] = value;
    q->rear = (q->rear + 1) % q->capacity;
    q->count++;
    return true;
}

static int queue_dequeue(IntQueue* q) {
    if (q->count <= 0) return -1;
    int value = q->data[q->front];
    q->front = (q->front + 1) % q->capacity;
    q->count--;
    return value;
}

// ============================================================================
// 二、图生命周期管理与双索引邻接表构建
// ============================================================================

DependencyGraph* graph_create(int init_capacity) {
    if (init_capacity < 8) init_capacity = 8;
    DependencyGraph* g = static_cast<DependencyGraph*>(std::calloc(1, sizeof(DependencyGraph)));
    if (!g) return nullptr;

    g->vertices = static_cast<ComponentVertex*>(
        std::calloc(static_cast<size_t>(init_capacity), sizeof(ComponentVertex))
    );
    if (!g->vertices) {
        std::free(g);
        return nullptr;
    }
    g->num_vertices = 0;
    g->capacity = init_capacity;
    g->num_edges = 0;
    g->hash_insertions = 0;
    g->hash_collisions = 0;
    return g;
}

// 彻底释放所有边节点、漏洞节点、哈希表节点与顶点数组，确保零内存泄漏
void graph_destroy(DependencyGraph* g) {
    if (!g) return;
    if (g->vertices) {
        for (int i = 0; i < g->num_vertices; ++i) {
            EdgeNode* e = g->vertices[i].dep_head;
            while (e != nullptr) {
                EdgeNode* next = e->next;
                std::free(e);
                e = next;
            }
            e = g->vertices[i].rev_head;
            while (e != nullptr) {
                EdgeNode* next = e->next;
                std::free(e);
                e = next;
            }
            VulnNode* v = g->vertices[i].vuln_head;
            while (v != nullptr) {
                VulnNode* next = v->next;
                std::free(v);
                v = next;
            }
        }
        std::free(g->vertices);
        g->vertices = nullptr;
    }
    hash_table_free(g->key_table);
    hash_table_free(g->id_table);
    std::free(g);
}

// 顶点数组 2 倍扩容
static bool graph_grow(DependencyGraph* g) {
    int new_cap = g->capacity * 2;
    ComponentVertex* new_arr = static_cast<ComponentVertex*>(
        std::realloc(g->vertices, sizeof(ComponentVertex) * static_cast<size_t>(new_cap))
    );
    if (!new_arr) return false;
    std::memset(
        new_arr + g->capacity,
        0,
        sizeof(ComponentVertex) * static_cast<size_t>(new_cap - g->capacity)
    );
    g->vertices = new_arr;
    g->capacity = new_cap;
    return true;
}

int graph_find_by_key(const DependencyGraph* g, const char* name_at_ver) {
    if (!g || !name_at_ver) return -1;
    return hash_table_find(g->key_table, name_at_ver);
}

int graph_find_by_db_id(const DependencyGraph* g, int db_id) {
    if (!g) return -1;
    char id_buf[32];
    std::snprintf(id_buf, sizeof(id_buf), "%d", db_id);
    return hash_table_find(g->id_table, id_buf);
}

double graph_avg_bucket_len(const DependencyGraph* g) {
    if (!g) return 0.0;
    long long non_empty = 0;
    for (int i = 0; i < HASH_BUCKETS; ++i) {
        if (g->key_table[i] != nullptr) non_empty++;
        if (g->id_table[i] != nullptr) non_empty++;
    }
    if (non_empty == 0) return 0.0;
    return static_cast<double>(g->hash_insertions) / static_cast<double>(non_empty);
}

int graph_add_vertex(
    DependencyGraph* g,
    int db_id,
    const char* name,
    const char* version,
    const char* ecosystem
) {
    if (!g || !name || !version) return -1;

    int existing = graph_find_by_db_id(g, db_id);
    if (existing >= 0) return existing;

    if (g->num_vertices >= g->capacity) {
        if (!graph_grow(g)) return -1;
    }

    int idx = g->num_vertices++;
    ComponentVertex* v = &g->vertices[idx];
    v->db_id = db_id;
    v->graph_idx = idx;
    safe_copy_str(v->name, MAX_NAME_LEN, name);
    safe_copy_str(v->version, MAX_VER_LEN, version);
    safe_copy_str(v->ecosystem, MAX_ECO_LEN, ecosystem ? ecosystem : "Maven");
    v->in_degree = 0;
    v->out_degree = 0;
    v->vuln_head = nullptr;
    v->dep_head = nullptr;
    v->rev_head = nullptr;

    // 同步写入双哈希表索引
    char key_buf[256];
    std::snprintf(key_buf, sizeof(key_buf), "%s@%s", v->name, v->version);
    hash_table_insert(g->key_table, key_buf, idx, &g->hash_insertions, &g->hash_collisions);

    char id_buf[32];
    std::snprintf(id_buf, sizeof(id_buf), "%d", db_id);
    hash_table_insert(g->id_table, id_buf, idx, &g->hash_insertions, &g->hash_collisions);

    return idx;
}

// 插入有向依赖边：src_db_id 依赖 dst_db_id
// 正向表 dep_head: src -> dst；逆向表 rev_head: dst -> src（漏洞波及方向）
bool graph_add_edge(
    DependencyGraph* g,
    int edge_db_id,
    int src_db_id,
    int dst_db_id,
    bool is_runtime
) {
    if (!g) return false;
    int src_idx = graph_find_by_db_id(g, src_db_id);
    int dst_idx = graph_find_by_db_id(g, dst_db_id);
    if (src_idx < 0 || dst_idx < 0 || src_idx == dst_idx) return false;

    // 在正向邻接表中查重，防止重复插入同一依赖关系
    EdgeNode* cur = g->vertices[src_idx].dep_head;
    while (cur != nullptr) {
        if (cur->target_idx == dst_idx) {
            return false;
        }
        cur = cur->next;
    }

    EdgeNode* dep_node = static_cast<EdgeNode*>(std::malloc(sizeof(EdgeNode)));
    EdgeNode* rev_node = static_cast<EdgeNode*>(std::malloc(sizeof(EdgeNode)));
    if (!dep_node || !rev_node) {
        if (dep_node) std::free(dep_node);
        if (rev_node) std::free(rev_node);
        return false;
    }

    int rt_flag = is_runtime ? 1 : 0;

    dep_node->target_idx = dst_idx;
    dep_node->edge_db_id = edge_db_id;
    dep_node->is_runtime = rt_flag;
    dep_node->next = g->vertices[src_idx].dep_head;
    g->vertices[src_idx].dep_head = dep_node;
    g->vertices[src_idx].out_degree++;

    rev_node->target_idx = src_idx;
    rev_node->edge_db_id = edge_db_id;
    rev_node->is_runtime = rt_flag;
    rev_node->next = g->vertices[dst_idx].rev_head;
    g->vertices[dst_idx].rev_head = rev_node;
    g->vertices[dst_idx].in_degree++;

    g->num_edges++;
    return true;
}

void graph_add_vuln(
    DependencyGraph* g,
    int vuln_db_id,
    int comp_db_id,
    const char* cve_id,
    double cvss,
    const char* severity,
    const char* fixed_ver
) {
    if (!g || !cve_id) return;
    int idx = graph_find_by_db_id(g, comp_db_id);
    if (idx < 0) return;

    VulnNode* node = static_cast<VulnNode*>(std::malloc(sizeof(VulnNode)));
    if (!node) return;
    node->vuln_db_id = vuln_db_id;
    safe_copy_str(node->cve_id, sizeof(node->cve_id), cve_id);
    node->cvss_score = cvss;
    safe_copy_str(node->severity, sizeof(node->severity), severity ? severity : "MEDIUM");
    safe_copy_str(node->fixed_version, sizeof(node->fixed_version), fixed_ver ? fixed_ver : "");
    node->next = g->vertices[idx].vuln_head;
    g->vertices[idx].vuln_head = node;
}

// ============================================================================
// 三、多源逆向 BFS 波及追踪、双路径剪枝、VPSS 评分
// ============================================================================

// 辅助函数：沿逆向邻接表 rev_head 执行多源 BFS，返回 dist >= 1 的受影响节点数
static int run_reverse_bfs(
    const DependencyGraph* g,
    const int* seeds,
    int seed_count,
    bool runtime_only,
    IntQueue* q,
    int* dist,
    int* parent
) {
    int n = g->num_vertices;
    for (int i = 0; i < n; ++i) {
        dist[i] = -1;
        parent[i] = -1;
    }

    queue_reset(q);
    for (int i = 0; i < seed_count; ++i) {
        int s = seeds[i];
        if (s >= 0 && s < n && dist[s] == -1) {
            dist[s] = 0;
            parent[s] = -1;
            queue_enqueue(q, s);
        }
    }

    int affected_cnt = 0;
    while (!queue_is_empty(q)) {
        int u = queue_dequeue(q);
        EdgeNode* edge = g->vertices[u].rev_head;
        while (edge != nullptr) {
            if (!runtime_only || edge->is_runtime != 0) {
                int w = edge->target_idx;
                if (dist[w] == -1) {
                    dist[w] = dist[u] + 1;
                    parent[w] = u;
                    queue_enqueue(q, w);
                    affected_cnt++;
                }
            }
            edge = edge->next;
        }
    }
    return affected_cnt;
}

// 提取顶点关联漏洞的推荐修复版本（优先匹配查询的 CVE）
static std::string get_fixed_version(const ComponentVertex& v, const char* query_type, const char* query_value) {
    const char* fallback = "";
    VulnNode* cur = v.vuln_head;
    while (cur != nullptr) {
        if (query_type && std::strcmp(query_type, "cve") == 0 &&
            query_value && str_equals_nocase(cur->cve_id, query_value)) {
            if (cur->fixed_version[0] != '\0') {
                return std::string(cur->fixed_version);
            }
        }
        if (fallback[0] == '\0' && cur->fixed_version[0] != '\0') {
            fallback = cur->fixed_version;
        }
        cur = cur->next;
    }
    return std::string(fallback);
}

static std::string format_vertex_label(const ComponentVertex& v) {
    char buf[256];
    std::snprintf(buf, sizeof(buf), "%s@%s", v.name, v.version);
    return std::string(buf);
}

// ============================================================================
// 四、Top-K 高危传播枢纽：手写原地快速排序（Quicksort）
// ============================================================================

struct HubSortEntry {
    int graph_idx;
    int db_id;
    int depth;
    int downstream_cnt;
};

// 比较顺序：downstream_cnt 降序 -> depth 升序 -> db_id 升序
static bool hub_comes_before(const HubSortEntry& a, const HubSortEntry& b) {
    if (a.downstream_cnt != b.downstream_cnt) return a.downstream_cnt > b.downstream_cnt;
    if (a.depth != b.depth) return a.depth < b.depth;
    return a.db_id < b.db_id;
}

static void quicksort_hubs(HubSortEntry* arr, int left, int right) {
    if (left >= right) return;
    int i = left;
    int j = right;
    HubSortEntry pivot = arr[left + (right - left) / 2];

    while (i <= j) {
        while (hub_comes_before(arr[i], pivot)) i++;
        while (hub_comes_before(pivot, arr[j])) j--;
        if (i <= j) {
            HubSortEntry tmp = arr[i];
            arr[i] = arr[j];
            arr[j] = tmp;
            i++;
            j--;
        }
    }
    if (left < j) quicksort_hubs(arr, left, j);
    if (i < right) quicksort_hubs(arr, i, right);
}

// 计算单个受影响中间组件 u 在受影响子图内的下游可达受害组件数（不含自身）
static int count_downstream_affected(
    const DependencyGraph* g,
    int start_idx,
    const int* dist_active,
    bool prune_dev,
    IntQueue* q,
    int* visited,
    int stamp
) {
    queue_reset(q);
    visited[start_idx] = stamp;
    queue_enqueue(q, start_idx);
    int cnt = 0;

    while (!queue_is_empty(q)) {
        int u = queue_dequeue(q);
        EdgeNode* edge = g->vertices[u].rev_head;
        while (edge != nullptr) {
            if (!prune_dev || edge->is_runtime != 0) {
                int w = edge->target_idx;
                if (dist_active[w] >= 1 && visited[w] != stamp) {
                    visited[w] = stamp;
                    queue_enqueue(q, w);
                    cnt++;
                }
            }
            edge = edge->next;
        }
    }
    return cnt;
}

// ============================================================================
// 五、主分析入口：BFS + VPSS + Kahn 拓扑排序（含双向剥离环路定位）+ Top-K
// ============================================================================

bool graph_analyze_propagation(
    const DependencyGraph* g,
    const char* query_type,
    const char* query_value,
    bool prune_dev,
    int top_k,
    PropagationReport* out_report,
    std::string* err_msg
) {
    if (!g || !query_type || !query_value || !out_report) {
        if (err_msg) *err_msg = "invalid arguments to graph_analyze_propagation";
        return false;
    }

    int n = g->num_vertices;
    if (n == 0) {
        if (err_msg) *err_msg = "graph is empty";
        return false;
    }

    // 1. 解析多源或单源漏洞起点
    int* seeds = static_cast<int*>(std::malloc(sizeof(int) * static_cast<size_t>(n)));
    int seed_count = 0;
    if (!seeds) {
        if (err_msg) *err_msg = "out of memory";
        return false;
    }

    if (std::strcmp(query_type, "cve") == 0) {
        for (int i = 0; i < n; ++i) {
            VulnNode* vn = g->vertices[i].vuln_head;
            while (vn != nullptr) {
                if (str_equals_nocase(vn->cve_id, query_value)) {
                    seeds[seed_count++] = i;
                    break;
                }
                vn = vn->next;
            }
        }
        if (seed_count == 0) {
            std::free(seeds);
            if (err_msg) *err_msg = std::string("CVE not found in current project: ") + query_value;
            return false;
        }
    } else if (std::strcmp(query_type, "component") == 0) {
        int idx = graph_find_by_key(g, query_value);
        if (idx < 0) {
            std::free(seeds);
            if (err_msg) *err_msg = std::string("Component not found: ") + query_value;
            return false;
        }
        seeds[seed_count++] = idx;
    } else {
        std::free(seeds);
        if (err_msg) *err_msg = std::string("Unsupported query_type: ") + query_type;
        return false;
    }

    // 2. 分配核心算法临时工作数组（纯 C 数组 + 手写循环队列）
    int* dist_all = static_cast<int*>(std::malloc(sizeof(int) * static_cast<size_t>(n)));
    int* parent_all = static_cast<int*>(std::malloc(sizeof(int) * static_cast<size_t>(n)));
    int* dist_active = static_cast<int*>(std::malloc(sizeof(int) * static_cast<size_t>(n)));
    int* parent_active = static_cast<int*>(std::malloc(sizeof(int) * static_cast<size_t>(n)));
    IntQueue q;
    if (!dist_all || !parent_all || !dist_active || !parent_active || !queue_init(&q, n)) {
        std::free(seeds);
        std::free(dist_all);
        std::free(parent_all);
        std::free(dist_active);
        std::free(parent_active);
        if (err_msg) *err_msg = "out of memory allocating BFS buffers";
        return false;
    }

    // 3. 严谨双路径剪枝对比：先全量 BFS，再按需生产依赖 BFS，净差值即消除误报数
    int total_all = run_reverse_bfs(g, seeds, seed_count, false, &q, dist_all, parent_all);
    int pruned_cnt = 0;
    if (prune_dev) {
        int total_prod = run_reverse_bfs(g, seeds, seed_count, true, &q, dist_active, parent_active);
        pruned_cnt = total_all - total_prod;
    } else {
        std::memcpy(dist_active, dist_all, sizeof(int) * static_cast<size_t>(n));
        std::memcpy(parent_active, parent_all, sizeof(int) * static_cast<size_t>(n));
        pruned_cnt = 0;
    }

    // 4. 汇总受影响统计与 VPSS 动态传播影响评分
    out_report->target_label = query_value;
    out_report->direct_cnt = 0;
    out_report->trans_cnt = 0;
    out_report->pruned_cnt = pruned_cnt;
    out_report->max_depth = 0;
    out_report->avg_depth = 0.0;
    out_report->vpss_score = 0.0;
    out_report->nodes.clear();
    out_report->links.clear();
    out_report->has_cycle = false;
    out_report->cycle_nodes.clear();
    out_report->topo_levels.clear();
    out_report->top_k_hubs.clear();

    long long depth_sum = 0;
    int sub_count = 0;

    out_report->nodes.reserve(static_cast<size_t>(n));
    for (int i = 0; i < n; ++i) {
        const ComponentVertex& v = g->vertices[i];
        int d = dist_active[i];
        const char* status = "SAFE";
        if (d == 0) {
            status = "SOURCE";
            sub_count++;
        } else if (d == 1) {
            status = "DIRECT";
            out_report->direct_cnt++;
            depth_sum += d;
            sub_count++;
        } else if (d > 1) {
            status = "TRANSITIVE";
            out_report->trans_cnt++;
            depth_sum += d;
            sub_count++;
        }
        if (d > out_report->max_depth) {
            out_report->max_depth = d;
        }

        PropagationNodeResult nr;
        nr.db_id = v.db_id;
        nr.graph_idx = i;
        nr.depth = d;
        nr.parent_db_id = (parent_active[i] >= 0) ? g->vertices[parent_active[i]].db_id : -1;
        nr.status = status;
        out_report->nodes.push_back(nr);
    }

    int affected_total = out_report->direct_cnt + out_report->trans_cnt;
    if (affected_total > 0) {
        out_report->avg_depth = static_cast<double>(depth_sum) / static_cast<double>(affected_total);
        const double gamma = 50.0;
        const double w1 = 1.0;
        const double w2 = 0.6;
        const double l_norm = 10.0;
        const double k_factor = 2.0;
        double pbf = std::log(
            1.0 + gamma * (w1 * out_report->direct_cnt + w2 * out_report->trans_cnt) / static_cast<double>(n)
        );
        double pdf = 1.0 + (static_cast<double>(out_report->max_depth) + out_report->avg_depth) / (2.0 * l_norm);
        out_report->vpss_score = 10.0 * (1.0 - std::exp(-(pbf * pdf) / k_factor));
    }

    // 5. 生成边结果（契约方向：source_db_id = 底层被依赖节点 dst，target_db_id = 上游受害节点 src）
    out_report->links.reserve(static_cast<size_t>(g->num_edges));
    for (int u = 0; u < n; ++u) {
        EdgeNode* edge = g->vertices[u].rev_head;
        while (edge != nullptr) {
            int w = edge->target_idx;
            bool is_rt = (edge->is_runtime != 0);
            bool is_pruned = (prune_dev && !is_rt && dist_active[u] >= 0);
            bool is_prop = (dist_active[u] >= 0 && dist_active[w] >= 1 && (!prune_dev || is_rt));

            PropagationEdgeResult er;
            er.edge_db_id = edge->edge_db_id;
            er.source_db_id = g->vertices[u].db_id;
            er.target_db_id = g->vertices[w].db_id;
            er.is_runtime = is_rt;
            er.is_propagation_edge = is_prop;
            er.is_pruned = is_pruned;
            out_report->links.push_back(er);

            edge = edge->next;
        }
    }

    // 6. Kahn 自底向上拓扑修复规划 + 双向度数剥离精准环路隔离与续排
    int* in_sub = static_cast<int*>(std::calloc(static_cast<size_t>(n), sizeof(int)));
    int* placed = static_cast<int*>(std::calloc(static_cast<size_t>(n), sizeof(int)));
    int* sub_out = static_cast<int*>(std::calloc(static_cast<size_t>(n), sizeof(int)));
    int* rem_in = static_cast<int*>(std::calloc(static_cast<size_t>(n), sizeof(int)));
    int* peeled = static_cast<int*>(std::calloc(static_cast<size_t>(n), sizeof(int)));
    int* comp_vis = static_cast<int*>(std::calloc(static_cast<size_t>(n), sizeof(int)));
    IntQueue peel_q;

    if (in_sub && placed && sub_out && rem_in && peeled && comp_vis && queue_init(&peel_q, n)) {
        for (int i = 0; i < n; ++i) {
            if (dist_active[i] >= 0) {
                in_sub[i] = 1;
            }
        }
        // 统计子图内各节点依赖底层子图节点的数量 sub_out[v]
        for (int i = 0; i < n; ++i) {
            if (!in_sub[i]) continue;
            int cnt = 0;
            EdgeNode* e = g->vertices[i].dep_head;
            while (e != nullptr) {
                if (in_sub[e->target_idx] && (!prune_dev || e->is_runtime != 0)) {
                    cnt++;
                }
                e = e->next;
            }
            sub_out[i] = cnt;
        }

        queue_reset(&q);
        for (int i = 0; i < n; ++i) {
            if (in_sub[i] && sub_out[i] == 0) {
                queue_enqueue(&q, i);
            }
        }

        int placed_count = 0;
        int step = 1;
        bool recorded_true_cycle = false;
        int stamp = 1;

        while (placed_count < sub_count) {
            if (!queue_is_empty(&q)) {
                // 第一阶段：正常按层（Wave）排出 sub_out == 0 的节点
                int wave_size = q.count;
                TopoLevel lvl;
                lvl.step = step++;
                lvl.is_cycle_group = false;

                int* wave_nodes = static_cast<int*>(std::malloc(sizeof(int) * static_cast<size_t>(wave_size)));
                int actual_wave = 0;
                for (int k = 0; k < wave_size; ++k) {
                    int u = queue_dequeue(&q);
                    if (u < 0 || placed[u]) continue;
                    placed[u] = 1;
                    placed_count++;
                    wave_nodes[actual_wave++] = u;

                    TopoStepItem item;
                    item.db_id = g->vertices[u].db_id;
                    item.label = format_vertex_label(g->vertices[u]);
                    item.fixed_version = get_fixed_version(g->vertices[u], query_type, query_value);
                    lvl.nodes.push_back(item);
                }

                // 递减本波节点在子图内所有上游依赖方的 sub_out
                for (int k = 0; k < actual_wave; ++k) {
                    int u = wave_nodes[k];
                    EdgeNode* e = g->vertices[u].rev_head;
                    while (e != nullptr) {
                        int w = e->target_idx;
                        if (in_sub[w] && !placed[w] && (!prune_dev || e->is_runtime != 0)) {
                            sub_out[w]--;
                            if (sub_out[w] == 0) {
                                queue_enqueue(&q, w);
                            }
                        }
                        e = e->next;
                    }
                }
                std::free(wave_nodes);
                if (!lvl.nodes.empty()) {
                    out_report->topo_levels.push_back(lvl);
                }
            } else {
                // 第二阶段：队列提前排空，说明剩余未出队子集 R 中存在循环依赖
                out_report->has_cycle = true;

                // 计算 R 内每个节点被 R 内其他节点依赖的次数 rem_in[v]
                for (int i = 0; i < n; ++i) {
                    peeled[i] = 0;
                    rem_in[i] = 0;
                    if (!in_sub[i] || placed[i]) continue;
                    int cnt = 0;
                    EdgeNode* e = g->vertices[i].rev_head;
                    while (e != nullptr) {
                        int w = e->target_idx;
                        if (in_sub[w] && !placed[w] && (!prune_dev || e->is_runtime != 0)) {
                            cnt++;
                        }
                        e = e->next;
                    }
                    rem_in[i] = cnt;
                }

                // 逆向剥离所有 rem_in == 0 的下游无辜节点（挂在环路上的顶层业务）
                queue_reset(&peel_q);
                for (int i = 0; i < n; ++i) {
                    if (in_sub[i] && !placed[i] && rem_in[i] == 0) {
                        peeled[i] = 1;
                        queue_enqueue(&peel_q, i);
                    }
                }
                while (!queue_is_empty(&peel_q)) {
                    int u = queue_dequeue(&peel_q);
                    EdgeNode* e = g->vertices[u].dep_head;
                    while (e != nullptr) {
                        int d = e->target_idx;
                        if (in_sub[d] && !placed[d] && !peeled[d] && (!prune_dev || e->is_runtime != 0)) {
                            rem_in[d]--;
                            if (rem_in[d] == 0) {
                                peeled[d] = 1;
                                queue_enqueue(&peel_q, d);
                            }
                        }
                        e = e->next;
                    }
                }

                // 首次发现环时记录全部真环节点标签（不含无辜上游与底层源节点）
                if (!recorded_true_cycle) {
                    for (int i = 0; i < n; ++i) {
                        if (in_sub[i] && !placed[i] && !peeled[i]) {
                            out_report->cycle_nodes.push_back(format_vertex_label(g->vertices[i]));
                        }
                    }
                    recorded_true_cycle = true;
                }

                // 选择真环集合中当前最小 depth 的节点，提取其连通环节点作为协同升级批次
                int seed = -1;
                int min_depth = 1000000000;
                for (int i = 0; i < n; ++i) {
                    if (in_sub[i] && !placed[i] && !peeled[i]) {
                        if (dist_active[i] < min_depth) {
                            min_depth = dist_active[i];
                            seed = i;
                        }
                    }
                }

                if (seed < 0) {
                    // 兜底防死循环：若因异常状态无未剥离节点，取首个未排节点推进
                    for (int i = 0; i < n; ++i) {
                        if (in_sub[i] && !placed[i]) {
                            seed = i;
                            break;
                        }
                    }
                    if (seed < 0) break;
                }

                TopoLevel lvl;
                lvl.step = step++;
                lvl.is_cycle_group = true;

                int* batch = static_cast<int*>(std::malloc(sizeof(int) * static_cast<size_t>(n)));
                int batch_cnt = 0;

                queue_reset(&peel_q);
                stamp++;
                comp_vis[seed] = stamp;
                queue_enqueue(&peel_q, seed);

                while (!queue_is_empty(&peel_q)) {
                    int u = queue_dequeue(&peel_q);
                    batch[batch_cnt++] = u;

                    EdgeNode* e = g->vertices[u].dep_head;
                    while (e != nullptr) {
                        int d = e->target_idx;
                        if (in_sub[d] && !placed[d] && !peeled[d] && comp_vis[d] != stamp &&
                            (!prune_dev || e->is_runtime != 0)) {
                            comp_vis[d] = stamp;
                            queue_enqueue(&peel_q, d);
                        }
                        e = e->next;
                    }
                    e = g->vertices[u].rev_head;
                    while (e != nullptr) {
                        int w = e->target_idx;
                        if (in_sub[w] && !placed[w] && !peeled[w] && comp_vis[w] != stamp &&
                            (!prune_dev || e->is_runtime != 0)) {
                            comp_vis[w] = stamp;
                            queue_enqueue(&peel_q, w);
                        }
                        e = e->next;
                    }
                }

                for (int k = 0; k < batch_cnt; ++k) {
                    int u = batch[k];
                    if (placed[u]) continue;
                    placed[u] = 1;
                    placed_count++;

                    TopoStepItem item;
                    item.db_id = g->vertices[u].db_id;
                    item.label = format_vertex_label(g->vertices[u]);
                    item.fixed_version = get_fixed_version(g->vertices[u], query_type, query_value);
                    lvl.nodes.push_back(item);
                }

                // 递减环路批次上游依赖方的 sub_out，使上层网关等正常节点继续入队续排
                for (int k = 0; k < batch_cnt; ++k) {
                    int u = batch[k];
                    EdgeNode* e = g->vertices[u].rev_head;
                    while (e != nullptr) {
                        int w = e->target_idx;
                        if (in_sub[w] && !placed[w] && (!prune_dev || e->is_runtime != 0)) {
                            sub_out[w]--;
                            if (sub_out[w] == 0) {
                                queue_enqueue(&q, w);
                            }
                        }
                        e = e->next;
                    }
                }

                std::free(batch);
                if (!lvl.nodes.empty()) {
                    out_report->topo_levels.push_back(lvl);
                }
            }
        }
        queue_free(&peel_q);
    }

    std::free(in_sub);
    std::free(placed);
    std::free(sub_out);
    std::free(rem_in);
    std::free(peeled);
    std::free(comp_vis);

    // 7. Top-K 高危传播枢纽识别（手写原地快排）
    if (top_k <= 0) top_k = 10;
    if (affected_total > 0) {
        int* visited = static_cast<int*>(std::calloc(static_cast<size_t>(n), sizeof(int)));
        HubSortEntry* hubs = static_cast<HubSortEntry*>(
            std::malloc(sizeof(HubSortEntry) * static_cast<size_t>(affected_total))
        );
        int hub_count = 0;
        if (visited && hubs) {
            int stamp = 1;
            for (int i = 0; i < n; ++i) {
                if (dist_active[i] < 1) continue;
                int down = count_downstream_affected(g, i, dist_active, prune_dev, &q, visited, stamp++);
                if (down > 0) {
                    hubs[hub_count].graph_idx = i;
                    hubs[hub_count].db_id = g->vertices[i].db_id;
                    hubs[hub_count].depth = dist_active[i];
                    hubs[hub_count].downstream_cnt = down;
                    hub_count++;
                }
            }
            if (hub_count > 1) {
                quicksort_hubs(hubs, 0, hub_count - 1);
            }
            int limit = (hub_count < top_k) ? hub_count : top_k;
            for (int i = 0; i < limit; ++i) {
                const ComponentVertex& v = g->vertices[hubs[i].graph_idx];
                HubItem item;
                item.db_id = hubs[i].db_id;
                item.label = format_vertex_label(v);
                item.depth = hubs[i].depth;
                item.downstream_cnt = hubs[i].downstream_cnt;
                item.impact_share_pct =
                    static_cast<double>(hubs[i].downstream_cnt) * 100.0 / static_cast<double>(affected_total);
                out_report->top_k_hubs.push_back(item);
            }
        }
        std::free(visited);
        std::free(hubs);
    }

    queue_free(&q);
    std::free(seeds);
    std::free(dist_all);
    std::free(parent_all);
    std::free(dist_active);
    std::free(parent_active);
    return true;
}

// ============================================================================
// 六、最短暴露路径还原（沿 parent_db_id 回溯至 depth == 0 源节点）
// ============================================================================

std::vector<int> graph_reconstruct_shortest_path(const PropagationReport& report, int target_db_id) {
    std::vector<int> reversed;
    int cur_id = target_db_id;
    int max_steps = static_cast<int>(report.nodes.size()) + 1;

    while (max_steps-- > 0) {
        const PropagationNodeResult* found = nullptr;
        for (size_t i = 0; i < report.nodes.size(); ++i) {
            if (report.nodes[i].db_id == cur_id) {
                found = &report.nodes[i];
                break;
            }
        }
        if (!found || found->depth < 0) {
            return {};
        }
        reversed.push_back(found->db_id);
        if (found->depth == 0 || found->parent_db_id < 0) {
            break;
        }
        cur_id = found->parent_db_id;
    }

    // 反转得到 [source_db_id, ..., target_db_id]
    std::vector<int> path;
    path.reserve(reversed.size());
    for (int i = static_cast<int>(reversed.size()) - 1; i >= 0; --i) {
        path.push_back(reversed[static_cast<size_t>(i)]);
    }
    return path;
}

// ============================================================================
// 七、数据结构性能基准实验室（幂律合成 DAG：邻接表 vs 邻接矩阵 & 正向全扫 vs 逆向 BFS）
// ============================================================================

// 手写确定性 Xorshift32 伪随机数生成器
static unsigned int xorshift32(unsigned int* state) {
    unsigned int x = *state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    *state = x;
    return x;
}

std::vector<BenchmarkPoint> graph_run_benchmarks(const std::vector<int>& scales) {
    std::vector<BenchmarkPoint> results;
    results.reserve(scales.size());

    for (size_t s_idx = 0; s_idx < scales.size(); ++s_idx) {
        int v_count = scales[s_idx];
        if (v_count < 16) continue;

        DependencyGraph* g = graph_create(v_count);
        if (!g) continue;

        // 构造幂律偏置的合成 DAG（每个节点最多依赖 4 个更早的底层节点）
        for (int i = 0; i < v_count; ++i) {
            char name[32];
            std::snprintf(name, sizeof(name), "bench-%d", i);
            graph_add_vertex(g, i + 1, name, "1.0.0", "npm");
        }

        unsigned int rng = 0x9E3779B9U ^ static_cast<unsigned int>(v_count);
        int edge_id = 1;
        for (int i = 1; i < v_count; ++i) {
            int deg = 4;
            if (i < deg) deg = i;
            for (int k = 0; k < deg; ++k) {
                // 通过两次取模偏置到低序号热点底层库，形成幂律扇入分布
                int range = (i > 1) ? i : 1;
                unsigned int r = xorshift32(&rng) % static_cast<unsigned int>(range);
                int target = static_cast<int>((static_cast<double>(r) * static_cast<double>(r)) / static_cast<double>(range));
                if (target >= i) target = i - 1;
                if (graph_add_edge(g, edge_id, i + 1, target + 1, true)) {
                    edge_id++;
                }
            }
        }

        // 邻接表结构字节数（双头指针 + 基础度信息 + 2*E 条 EdgeNode） vs 稠密邻接矩阵字节数（V*V）
        long long vertex_index_bytes = static_cast<long long>(g->num_vertices) *
            static_cast<long long>(sizeof(EdgeNode*) * 2 + sizeof(int) * 4);
        long long edge_list_bytes = static_cast<long long>(g->num_edges) * 2LL *
            static_cast<long long>(sizeof(EdgeNode));
        long long adj_list_bytes = vertex_index_bytes + edge_list_bytes;
        long long adj_matrix_bytes = static_cast<long long>(v_count) * static_cast<long long>(v_count);

        // 实测 1：逆向邻接表 BFS（从底层热点节点 0 一次扩散追踪）
        int* dist = static_cast<int*>(std::malloc(sizeof(int) * static_cast<size_t>(v_count)));
        int* parent = static_cast<int*>(std::malloc(sizeof(int) * static_cast<size_t>(v_count)));
        unsigned char* infected = static_cast<unsigned char*>(std::calloc(static_cast<size_t>(v_count), 1));
        IntQueue q;
        queue_init(&q, v_count);

        // 选取中层组件节点作为基准漏洞源，真实体现逆向 BFS 的局部可达子图剪枝优势
        // （正向无逆邻接表方案每轮都必须全图扫描所有 V 个顶点与 E 条边）
        int root = v_count / 4;
        auto t0 = std::chrono::high_resolution_clock::now();
        run_reverse_bfs(g, &root, 1, false, &q, dist, parent);
        auto t1 = std::chrono::high_resolution_clock::now();
        double reverse_bfs_us =
            std::chrono::duration<double, std::micro>(t1 - t0).count();

        // 实测 2：无逆向索引时，仅靠正向邻接表 dep_head 多轮同步全图扫描找上游受害者
        // 使用 infected / next_infected 双缓冲避免顶点编号恰好为拓扑序时被单轮穿透
        unsigned char* next_infected = static_cast<unsigned char*>(std::calloc(static_cast<size_t>(v_count), 1));
        auto f0 = std::chrono::high_resolution_clock::now();
        infected[root] = 1;
        next_infected[root] = 1;
        bool changed = true;
        int guard = 0;
        while (changed && guard < v_count) {
            changed = false;
            guard++;
            for (int u = 0; u < v_count; ++u) {
                if (infected[u]) continue;
                EdgeNode* e = g->vertices[u].dep_head;
                while (e != nullptr) {
                    if (infected[e->target_idx]) {
                        next_infected[u] = 1;
                        changed = true;
                        break;
                    }
                    e = e->next;
                }
            }
            if (changed) {
                std::memcpy(infected, next_infected, static_cast<size_t>(v_count));
            }
        }
        auto f1 = std::chrono::high_resolution_clock::now();
        double forward_scan_us =
            std::chrono::duration<double, std::micro>(f1 - f0).count();
        std::free(next_infected);

        BenchmarkPoint pt;
        pt.scale_v = g->num_vertices;
        pt.scale_e = g->num_edges;
        pt.adj_list_bytes = adj_list_bytes;
        pt.adj_matrix_bytes = adj_matrix_bytes;
        pt.forward_scan_us = forward_scan_us;
        pt.reverse_bfs_us = reverse_bfs_us;
        results.push_back(pt);

        queue_free(&q);
        std::free(dist);
        std::free(parent);
        std::free(infected);
        graph_destroy(g);
    }

    return results;
}
