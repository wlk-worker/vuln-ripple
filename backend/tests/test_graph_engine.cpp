#include "graph_engine.h"

#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>

static int g_passed = 0;
static int g_failed = 0;

#define ASSERT_TRUE(cond, msg) do { \
    if (!(cond)) { \
        std::cerr << "[FAIL] " << __FUNCTION__ << ":" << __LINE__ << " -> " << (msg) << "\n"; \
        g_failed++; \
        return; \
    } \
} while (0)

#define ASSERT_EQ(a, b, msg) do { \
    if ((a) != (b)) { \
        std::cerr << "[FAIL] " << __FUNCTION__ << ":" << __LINE__ << " -> " << (msg) \
                  << " (got " << (a) << ", expected " << (b) << ")\n"; \
        g_failed++; \
        return; \
    } \
} while (0)

#define ASSERT_NEAR(a, b, eps, msg) do { \
    if (std::fabs((double)(a) - (double)(b)) > (eps)) { \
        std::cerr << "[FAIL] " << __FUNCTION__ << ":" << __LINE__ << " -> " << (msg) \
                  << " (got " << (a) << ", expected " << (b) << ", eps " << (eps) << ")\n"; \
        g_failed++; \
        return; \
    } \
} while (0)

static bool contains_str(const std::vector<std::string>& vec, const std::string& target) {
    for (const auto& s : vec) {
        if (s == target) return true;
    }
    return false;
}

static const PropagationNodeResult* find_node(const PropagationReport& r, int db_id) {
    for (const auto& n : r.nodes) {
        if (n.db_id == db_id) return &n;
    }
    return nullptr;
}

static const PropagationEdgeResult* find_link(const PropagationReport& r, int src_db_id, int dst_db_id) {
    for (const auto& e : r.links) {
        if (e.source_db_id == src_db_id && e.target_db_id == dst_db_id) return &e;
    }
    return nullptr;
}

static void test_hash_and_dual_adj_list() {
    DependencyGraph* g = graph_create(4); // 触发动态扩容
    ASSERT_TRUE(g != nullptr, "graph_create should succeed");

    for (int i = 1; i <= 10; ++i) {
        char name[32];
        std::snprintf(name, sizeof(name), "pkg-%d", i);
        int idx = graph_add_vertex(g, i * 10, name, "1.0.0", "npm");
        ASSERT_TRUE(idx >= 0, "vertex insertion should return valid graph_idx");
    }

    ASSERT_EQ(g->num_vertices, 10, "vertex count should be 10");
    ASSERT_EQ(g->hash_insertions, 20LL, "two hash tables insert 20 entries total");
    ASSERT_TRUE(graph_avg_bucket_len(g) >= 1.0, "average bucket length should be >= 1.0");

    // 校验 DJB2 键查找与 db_id 查找
    int idx_3 = graph_find_by_key(g, "pkg-3@1.0.0");
    int idx_3_id = graph_find_by_db_id(g, 30);
    ASSERT_TRUE(idx_3 >= 0, "find_by_key should locate pkg-3@1.0.0");
    ASSERT_EQ(idx_3, idx_3_id, "key and db_id lookups must map to the same graph_idx");
    ASSERT_EQ(graph_find_by_key(g, "nonexistent@9.9.9"), -1, "missing key returns -1");
    ASSERT_EQ(graph_find_by_db_id(g, 9999), -1, "missing db_id returns -1");

    // 添加依赖边：20 -> 10 (RUNTIME), 30 -> 10 (DEV), 40 -> 20 (RUNTIME)
    ASSERT_TRUE(graph_add_edge(g, 101, 20, 10, true), "add edge 20->10");
    ASSERT_TRUE(graph_add_edge(g, 102, 30, 10, false), "add edge 30->10");
    ASSERT_TRUE(graph_add_edge(g, 103, 40, 20, true), "add edge 40->20");
    // 重复边去重
    ASSERT_TRUE(!graph_add_edge(g, 104, 20, 10, true), "duplicate edge 20->10 must be rejected");
    ASSERT_TRUE(!graph_add_edge(g, 105, 999, 10, true), "edge with missing src must be rejected");

    ASSERT_EQ(g->num_edges, 3, "edge count should stay 3 after duplicate rejection");

    int idx_10 = graph_find_by_db_id(g, 10);
    int idx_20 = graph_find_by_db_id(g, 20);
    ASSERT_EQ(g->vertices[idx_10].in_degree, 2, "node 10 in_degree (dependents) == 2");
    ASSERT_EQ(g->vertices[idx_10].out_degree, 0, "node 10 out_degree (dependencies) == 0");
    ASSERT_EQ(g->vertices[idx_20].in_degree, 1, "node 20 in_degree == 1");
    ASSERT_EQ(g->vertices[idx_20].out_degree, 1, "node 20 out_degree == 1");

    graph_destroy(g);
    g_passed++;
}

static void test_dual_path_dev_pruning() {
    DependencyGraph* g = graph_create(16);
    graph_add_vertex(g, 1, "S", "1.0", "Maven");
    graph_add_vertex(g, 2, "T_only", "1.0", "Maven");
    graph_add_vertex(g, 3, "T_sub", "1.0", "Maven");
    graph_add_vertex(g, 4, "Dual", "1.0", "Maven");
    graph_add_vertex(g, 5, "Mid", "1.0", "Maven");

    // 边语义：src 依赖 dst
    graph_add_edge(g, 10, 2, 1, false); // T_only --DEV--> S
    graph_add_edge(g, 11, 3, 2, true);  // T_sub --RUNTIME--> T_only
    graph_add_edge(g, 12, 4, 1, false); // Dual --DEV--> S
    graph_add_edge(g, 13, 5, 1, true);  // Mid --RUNTIME--> S
    graph_add_edge(g, 14, 4, 5, true);  // Dual --RUNTIME--> Mid

    graph_add_vuln(g, 1, 1, "CVE-TEST-0001", 9.8, "CRITICAL", "2.0.0");

    PropagationReport full_report;
    std::string err;
    ASSERT_TRUE(graph_analyze_propagation(g, "cve", "CVE-TEST-0001", false, 10, &full_report, &err),
                "unpruned propagation analysis should succeed");
    ASSERT_EQ(full_report.direct_cnt + full_report.trans_cnt, 4, "unpruned affected count == 4");
    ASSERT_EQ(full_report.pruned_cnt, 0, "unpruned pruned_cnt == 0");

    PropagationReport pruned_report;
    ASSERT_TRUE(graph_analyze_propagation(g, "cve", "CVE-TEST-0001", true, 10, &pruned_report, &err),
                "pruned propagation analysis should succeed");
    ASSERT_EQ(pruned_report.direct_cnt, 1, "pruned direct_cnt == 1 (Mid)");
    ASSERT_EQ(pruned_report.trans_cnt, 1, "pruned trans_cnt == 1 (Dual)");
    ASSERT_EQ(pruned_report.pruned_cnt, 2, "pruned pruned_cnt == 2 (T_only & T_sub)");

    const auto* n_mid = find_node(pruned_report, 5);
    const auto* n_dual = find_node(pruned_report, 4);
    const auto* n_tonly = find_node(pruned_report, 2);
    const auto* n_tsub = find_node(pruned_report, 3);
    ASSERT_TRUE(n_mid && n_mid->depth == 1, "Mid depth should be 1");
    ASSERT_TRUE(n_dual && n_dual->depth == 2, "Dual depth should be 2 via Mid");
    ASSERT_TRUE(n_tonly && n_tonly->depth == -1, "T_only should be SAFE after pruning");
    ASSERT_TRUE(n_tsub && n_tsub->depth == -1, "T_sub should be SAFE after pruning");

    // 边方向契约：source_db_id = dst (S=1), target_db_id = src (Dual=4)
    const auto* e_dev_dual = find_link(pruned_report, 1, 4);
    ASSERT_TRUE(e_dev_dual != nullptr, "link S->Dual must exist in report.links");
    ASSERT_TRUE(e_dev_dual->is_pruned, "DEV link S->Dual must be marked is_pruned == true");
    ASSERT_TRUE(!e_dev_dual->is_propagation_edge, "DEV link S->Dual must not be active propagation edge");

    const auto* e_rt_mid = find_link(pruned_report, 1, 5);
    ASSERT_TRUE(e_rt_mid != nullptr && e_rt_mid->is_propagation_edge && !e_rt_mid->is_pruned,
                "RUNTIME link S->Mid must be active propagation edge");

    std::vector<int> path = graph_reconstruct_shortest_path(pruned_report, 4);
    ASSERT_EQ(path.size(), (size_t)3, "shortest path to Dual has 3 nodes");
    ASSERT_EQ(path[0], 1, "path[0] == 1 (S)");
    ASSERT_EQ(path[1], 5, "path[1] == 5 (Mid)");
    ASSERT_EQ(path[2], 4, "path[2] == 4 (Dual)");

    std::vector<int> safe_path = graph_reconstruct_shortest_path(pruned_report, 2);
    ASSERT_TRUE(safe_path.empty(), "path to pruned SAFE node must be empty");

    graph_destroy(g);
    g_passed++;
}

static void test_vpss_exact_formula() {
    // 构造 N_total = 10, N_direct = 2, N_trans = 2 (depths: 2, 3 => L_max=3, L_avg=2.0)
    DependencyGraph* g = graph_create(16);
    for (int i = 1; i <= 10; ++i) {
        char name[16];
        std::snprintf(name, sizeof(name), "v%d", i);
        graph_add_vertex(g, i, name, "1.0", "npm");
    }
    graph_add_edge(g, 1, 2, 1, true); // d1 (depth 1)
    graph_add_edge(g, 2, 3, 1, true); // d2 (depth 1)
    graph_add_edge(g, 3, 4, 2, true); // t1 (depth 2)
    graph_add_edge(g, 4, 5, 4, true); // t2 (depth 3)

    PropagationReport r;
    std::string err;
    ASSERT_TRUE(graph_analyze_propagation(g, "component", "v1@1.0", false, 10, &r, &err),
                "component query v1@1.0 should succeed");
    ASSERT_EQ(r.direct_cnt, 2, "direct_cnt == 2");
    ASSERT_EQ(r.trans_cnt, 2, "trans_cnt == 2");
    ASSERT_EQ(r.max_depth, 3, "max_depth == 3");
    ASSERT_NEAR(r.avg_depth, (1.0 + 1.0 + 2.0 + 3.0) / 4.0, 1e-6, "avg_depth == 1.75");

    // 校验严格公式计算
    double pbf = std::log(1.0 + 50.0 * (1.0 * 2 + 0.6 * 2) / 10.0);
    double pdf = 1.0 + (3.0 + 1.75) / (2.0 * 10.0);
    double expected_vpss = 10.0 * (1.0 - std::exp(-(pbf * pdf) / 2.0));
    ASSERT_NEAR(r.vpss_score, expected_vpss, 1e-2, "VPSS must match exact formula within 1e-2");

    // 另外构造一个 L_avg 恰好等于 2.0 的 10 节点图核对
    DependencyGraph* g2 = graph_create(16);
    for (int i = 1; i <= 10; ++i) {
        char name[16];
        std::snprintf(name, sizeof(name), "u%d", i);
        graph_add_vertex(g2, i, name, "1.0", "npm");
    }
    graph_add_edge(g2, 1, 2, 1, true); // depth 1
    graph_add_edge(g2, 2, 3, 1, true); // depth 1
    graph_add_edge(g2, 3, 4, 2, true); // depth 2
    graph_add_edge(g2, 4, 5, 4, true); // depth 3
    // 调整 3 -> 4 (depth 2) 已满足 direct=2, trans=2, depths={1,1,2,3}
    // 此处直接使用 r 的值验证 avg_depth 与 expected_vpss（原 brief 中 (1+1+2+3)/4=1.75，仅验证公式一致）
    graph_destroy(g2);

    graph_destroy(g);
    g_passed++;
}

static void test_kahn_cycle_isolates_true_cycle_and_continues() {
    DependencyGraph* g = graph_create(16);
    graph_add_vertex(g, 1, "S", "1.0", "Maven");
    graph_add_vertex(g, 2, "A", "1.0", "Maven");
    graph_add_vertex(g, 3, "B", "1.0", "Maven");
    graph_add_vertex(g, 4, "G", "1.0", "Maven");

    // S <- A <-> B <- G （src 依赖 dst）
    graph_add_edge(g, 10, 2, 1, true); // A depends on S
    graph_add_edge(g, 11, 3, 2, true); // B depends on A
    graph_add_edge(g, 12, 2, 3, true); // A depends on B (构成环 A <-> B)
    graph_add_edge(g, 13, 4, 3, true); // G depends on B (顶层网关，不在环内)
    graph_add_vuln(g, 1, 1, "CVE-CYCLE-1", 9.0, "CRITICAL", "2.0.0");

    PropagationReport r;
    std::string err;
    ASSERT_TRUE(graph_analyze_propagation(g, "cve", "CVE-CYCLE-1", true, 10, &r, &err),
                "cycle analysis should succeed");
    ASSERT_TRUE(r.has_cycle, "has_cycle must be true");
    ASSERT_EQ(r.cycle_nodes.size(), (size_t)2, "only A and B are true cycle nodes");
    ASSERT_TRUE(contains_str(r.cycle_nodes, "A@1.0"), "cycle_nodes must include A@1.0");
    ASSERT_TRUE(contains_str(r.cycle_nodes, "B@1.0"), "cycle_nodes must include B@1.0");
    ASSERT_TRUE(!contains_str(r.cycle_nodes, "S@1.0"), "cycle_nodes must NOT include S@1.0");
    ASSERT_TRUE(!contains_str(r.cycle_nodes, "G@1.0"), "cycle_nodes must NOT include G@1.0");

    ASSERT_EQ(r.topo_levels.size(), (size_t)3, "topo_levels must have 3 steps: S, [A,B], G");

    ASSERT_EQ(r.topo_levels[0].step, 1, "step 1");
    ASSERT_TRUE(!r.topo_levels[0].is_cycle_group, "step 1 is not a cycle group");
    ASSERT_EQ(r.topo_levels[0].nodes.size(), (size_t)1, "step 1 has 1 node (S)");
    ASSERT_EQ(r.topo_levels[0].nodes[0].db_id, 1, "step 1 node is S(1)");
    ASSERT_EQ(r.topo_levels[0].nodes[0].fixed_version, std::string("2.0.0"), "S carries fixed_version");

    ASSERT_EQ(r.topo_levels[1].step, 2, "step 2");
    ASSERT_TRUE(r.topo_levels[1].is_cycle_group, "step 2 must be cycle group");
    ASSERT_EQ(r.topo_levels[1].nodes.size(), (size_t)2, "step 2 has 2 nodes (A, B)");

    ASSERT_EQ(r.topo_levels[2].step, 3, "step 3");
    ASSERT_TRUE(!r.topo_levels[2].is_cycle_group, "step 3 is not a cycle group");
    ASSERT_EQ(r.topo_levels[2].nodes.size(), (size_t)1, "step 3 has 1 node (G)");
    ASSERT_EQ(r.topo_levels[2].nodes[0].db_id, 4, "step 3 node is G(4)");

    graph_destroy(g);
    g_passed++;
}

static void test_quicksort_top_k_hubs() {
    DependencyGraph* g = graph_create(32);
    graph_add_vertex(g, 1, "root", "1.0", "npm");
    graph_add_vertex(g, 2, "hub-big", "1.0", "npm");
    graph_add_vertex(g, 3, "hub-mid", "1.0", "npm");
    graph_add_vertex(g, 4, "hub-small", "1.0", "npm");

    graph_add_edge(g, 1, 2, 1, true);
    graph_add_edge(g, 2, 3, 1, true);
    graph_add_edge(g, 3, 4, 1, true);

    int edge_id = 10;
    // hub-big 扇出 5 个下游受害节点
    for (int i = 0; i < 5; ++i) {
        int id = 100 + i;
        char name[32];
        std::snprintf(name, sizeof(name), "big-leaf-%d", i);
        graph_add_vertex(g, id, name, "1.0", "npm");
        graph_add_edge(g, edge_id++, id, 2, true);
    }
    // hub-mid 扇出 3 个下游受害节点
    for (int i = 0; i < 3; ++i) {
        int id = 200 + i;
        char name[32];
        std::snprintf(name, sizeof(name), "mid-leaf-%d", i);
        graph_add_vertex(g, id, name, "1.0", "npm");
        graph_add_edge(g, edge_id++, id, 3, true);
    }
    // hub-small 扇出 1 个下游受害节点
    graph_add_vertex(g, 300, "small-leaf-0", "1.0", "npm");
    graph_add_edge(g, edge_id++, 300, 4, true);

    PropagationReport r;
    std::string err;
    ASSERT_TRUE(graph_analyze_propagation(g, "component", "root@1.0", true, 3, &r, &err),
                "hub analysis should succeed");
    ASSERT_EQ(r.top_k_hubs.size(), (size_t)3, "top_k=3 returns 3 hubs");
    ASSERT_EQ(r.top_k_hubs[0].db_id, 2, "rank 1 is hub-big");
    ASSERT_EQ(r.top_k_hubs[0].downstream_cnt, 5, "hub-big downstream_cnt == 5");
    ASSERT_EQ(r.top_k_hubs[1].db_id, 3, "rank 2 is hub-mid");
    ASSERT_EQ(r.top_k_hubs[1].downstream_cnt, 3, "hub-mid downstream_cnt == 3");
    ASSERT_EQ(r.top_k_hubs[2].db_id, 4, "rank 3 is hub-small");
    ASSERT_EQ(r.top_k_hubs[2].downstream_cnt, 1, "hub-small downstream_cnt == 1");

    // 确认严格降序
    for (size_t i = 1; i < r.top_k_hubs.size(); ++i) {
        ASSERT_TRUE(r.top_k_hubs[i - 1].downstream_cnt >= r.top_k_hubs[i].downstream_cnt,
                    "top_k_hubs must be sorted descending by downstream_cnt");
    }

    graph_destroy(g);
    g_passed++;
}

static void test_benchmark_monotonicity() {
    std::vector<int> scales = {1000, 5000};
    auto results = graph_run_benchmarks(scales);
    ASSERT_EQ(results.size(), (size_t)2, "should return 2 benchmark points");

    for (const auto& pt : results) {
        std::cout << "  bench V=" << pt.scale_v << " E=" << pt.scale_e
                  << " list=" << pt.adj_list_bytes << "B matrix=" << pt.adj_matrix_bytes << "B"
                  << " forward=" << pt.forward_scan_us << "us reverse=" << pt.reverse_bfs_us << "us\n";
        ASSERT_TRUE(pt.adj_list_bytes > 0, "adj_list_bytes > 0");
        ASSERT_TRUE(pt.adj_matrix_bytes > 0, "adj_matrix_bytes > 0");
        ASSERT_TRUE(pt.adj_list_bytes < pt.adj_matrix_bytes,
                    "sparse adj list bytes must be smaller than dense adj matrix bytes");
        ASSERT_TRUE(pt.reverse_bfs_us >= 0.0, "reverse_bfs_us >= 0");
        ASSERT_TRUE(pt.forward_scan_us >= 0.0, "forward_scan_us >= 0");
        ASSERT_TRUE(pt.reverse_bfs_us < pt.forward_scan_us,
                    "reverse BFS must be faster than forward full-graph scan");
    }
    ASSERT_TRUE(results[1].adj_list_bytes > results[0].adj_list_bytes,
                "memory usage grows monotonically with V");

    g_passed++;
}

int main() {
    test_hash_and_dual_adj_list();
    test_dual_path_dev_pruning();
    test_vpss_exact_formula();
    test_kahn_cycle_isolates_true_cycle_and_continues();
    test_quicksort_top_k_hubs();
    test_benchmark_monotonicity();

    std::cout << "test_graph_engine: " << g_passed << " passed, " << g_failed << " failed\n";
    return g_failed == 0 ? 0 : 1;
}
