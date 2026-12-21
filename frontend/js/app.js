/* VulnRipple - Vue 3 Application Controller */
(function () {
  'use strict';

  const { createApp, ref, reactive, computed, nextTick, onMounted, onBeforeUnmount } = Vue;
  const TOKEN_KEY = 'vr_token';

  createApp({
    setup() {
      // Auth state
      const token = ref(localStorage.getItem(TOKEN_KEY) || '');
      const user = ref(null);
      const authLoading = ref(false);
      const loginForm = reactive({ username: '', password: '' });

      // Navigation & Workspace
      const activeView = ref('graph');
      const assetTab = ref('projects');
      const projects = ref([]);
      const currentProject = ref('demo');

      // Toast stack
      const toasts = ref([]);
      let toastSeq = 1;
      function showToast(message, type) {
        const id = toastSeq++;
        toasts.value.push({ id, message, type: type || 'info' });
        setTimeout(() => {
          toasts.value = toasts.value.filter(t => t.id !== id);
        }, 3200);
      }

      // API helper
      async function apiFetch(path, options) {
        const opts = Object.assign({}, options || {});
        const headers = Object.assign({}, opts.headers || {});
        if (token.value) {
          headers['Authorization'] = 'Bearer ' + token.value;
        }
        if (opts.body && !(opts.body instanceof FormData) && typeof opts.body === 'object') {
          headers['Content-Type'] = 'application/json';
          opts.body = JSON.stringify(opts.body);
        }
        opts.headers = headers;

        const resp = await fetch(path, opts);
        let payload = null;
        try {
          payload = await resp.json();
        } catch (e) {
          throw new Error('服务响应异常 (HTTP ' + resp.status + ')');
        }
        if (!resp.ok || (payload && payload.code && payload.code >= 400)) {
          if (resp.status === 401 && path !== '/api/auth/login') {
            handleLogout(true);
          }
          throw new Error((payload && payload.msg) || ('请求失败 (HTTP ' + resp.status + ')'));
        }
        return payload ? payload.data : null;
      }

      // Graph & Analysis state
      const graphHost = ref(null);
      const hubsChartHost = ref(null);
      const benchMemHost = ref(null);
      const benchLatHost = ref(null);
      let graphView = null;

      const graphStats = ref({
        num_vertices: 0,
        num_edges: 0,
        hash_buckets: 0,
        hash_insertions: 0,
        hash_collisions: 0,
        avg_bucket_len: 0
      });
      const globalNodes = ref([]);
      const globalLinks = ref([]);
      const analysisResult = ref(null);
      const analyzing = ref(false);

      const searchType = ref('cve');
      const searchQuery = ref('');
      const showSuggest = ref(false);
      const pruneDev = ref(true);
      const onlyAffected = ref(false);
      const depthLimit = ref(1);

      // Drawer & Shortest Path
      const drawerOpen = ref(false);
      const selectedNode = ref(null);
      const pathDetail = ref(null);
      const pathLoading = ref(false);

      // Asset Center state
      const vulns = ref([]);
      const vulnSearch = ref('');
      const scans = ref([]);
      const allComponentsForSuggest = ref([]);

      const compQuery = reactive({ q: '', page: 1, size: 20 });
      const compState = reactive({ total: 0, items: [] });
      const compForm = reactive({ name: '', version: '', ecosystem: 'Maven' });

      const depQuery = reactive({ q: '', page: 1, size: 20 });
      const depState = reactive({ total: 0, items: [] });
      const depForm = reactive({ src_id: '', dst_id: '', dep_scope: 'RUNTIME' });

      const vulnForm = reactive({
        component_id: '',
        cve_id: '',
        cvss_score: 7.5,
        severity: 'HIGH',
        fixed_version: '',
        description: ''
      });

      const importForm = reactive({
        project_key: '',
        name: '',
        description: '',
        mode: 'single',
        overwrite: true,
        file: null,
        nodes_file: null,
        edges_file: null,
        vulns_file: null
      });
      const importing = ref(false);
      const dropActive = ref(false);
      const syncingOsvKey = ref('');

      // Benchmark state
      const availableScales = [1000, 5000, 10000, 20000, 50000];
      const selectedScales = ref([1000, 5000, 10000, 20000, 50000]);
      const benchmarking = ref(false);
      const benchmarkResults = ref([]);

      // Computed
      const isAdmin = computed(() => !!(user.value && user.value.role === 'ADMIN'));

      const viewTitle = computed(() => {
        if (activeView.value === 'graph') return '漏洞传播图谱';
        if (activeView.value === 'remediation') return '拓扑修复规划与高危枢纽';
        if (activeView.value === 'assets') return 'SBOM 项目资产与情报中心';
        if (activeView.value === 'benchmark') return '图引擎性能基准实验室';
        return 'VulnRipple';
      });

      const currentProjectMeta = computed(() => {
        return projects.value.find(p => p.project_key === currentProject.value) || null;
      });

      const summary = computed(() => {
        if (analysisResult.value && analysisResult.value.summary) {
          return analysisResult.value.summary;
        }
        return {
          target_label: '',
          direct_cnt: 0,
          trans_cnt: 0,
          pruned_cnt: 0,
          max_depth: 0,
          avg_depth: 0,
          vpss_score: 0
        };
      });

      const maxSliderDepth = computed(() => {
        const d = Number(summary.value.max_depth || 1);
        return d > 0 ? d : 1;
      });

      const remediationLevels = computed(() => {
        if (analysisResult.value && analysisResult.value.remediation_plan && Array.isArray(analysisResult.value.remediation_plan.topo_levels)) {
          return analysisResult.value.remediation_plan.topo_levels;
        }
        return [];
      });

      const topKHubs = computed(() => {
        if (analysisResult.value && Array.isArray(analysisResult.value.top_k_hubs)) {
          return analysisResult.value.top_k_hubs;
        }
        return [];
      });

      const filteredSuggestions = computed(() => {
        const q = (searchQuery.value || '').trim().toLowerCase();
        const out = [];
        if (searchType.value === 'cve') {
          const seen = new Set();
          for (const v of vulns.value) {
            if (!v.cve_id || seen.has(v.cve_id)) continue;
            if (!q || v.cve_id.toLowerCase().includes(q) || (v.component_label || '').toLowerCase().includes(q)) {
              seen.add(v.cve_id);
              out.push({
                key: 'cve-' + v.cve_id,
                value: v.cve_id,
                meta: v.severity + ' · ' + (v.component_label || '')
              });
            }
            if (out.length >= 25) break;
          }
        } else {
          for (const c of allComponentsForSuggest.value) {
            const lbl = c.name + '@' + c.version;
            if (!q || lbl.toLowerCase().includes(q)) {
              out.push({
                key: 'comp-' + c.id,
                value: lbl,
                meta: c.ecosystem + ' · 入度 ' + (c.in_degree || 0)
              });
            }
            if (out.length >= 25) break;
          }
        }
        return out;
      });

      const compTotalPages = computed(() => Math.max(1, Math.ceil(compState.total / compQuery.size)));
      const depTotalPages = computed(() => Math.max(1, Math.ceil(depState.total / depQuery.size)));

      // UI helper classes
      function statusBadgeClass(status) {
        if (status === 'SOURCE') return 'badge-red';
        if (status === 'DIRECT') return 'badge-orange';
        if (status === 'TRANSITIVE') return 'badge-amber';
        return 'badge-slate';
      }

      function severityBadgeClass(sev) {
        if (sev === 'CRITICAL') return 'badge-red';
        if (sev === 'HIGH') return 'badge-orange';
        if (sev === 'MEDIUM') return 'badge-amber';
        return 'badge-slate';
      }

      function formatBytes(bytes) {
        const b = Number(bytes || 0);
        if (b >= 1024 * 1024) return (b / (1024 * 1024)).toFixed(2) + ' MB';
        if (b >= 1024) return (b / 1024).toFixed(1) + ' KB';
        return b + ' B';
      }

      // Graph initialization & handlers
      function ensureGraphView() {
        if (!graphHost.value || graphView) return;
        graphView = new window.VulnGraphView(graphHost.value, {
          onNodeClick: handleNodeClick,
          onBackgroundClick: closeDrawer
        });
      }

      async function handleNodeClick(node) {
        selectedNode.value = node;
        drawerOpen.value = true;
        pathDetail.value = null;
        if (analysisResult.value && typeof node.depth === 'number' && node.depth >= 0) {
          pathLoading.value = true;
          try {
            const url = '/api/analyze/path?project=' + encodeURIComponent(currentProject.value) +
              '&target_id=' + encodeURIComponent(node.id) +
              '&scan_id=' + encodeURIComponent(analysisResult.value.scan_id);
            const data = await apiFetch(url);
            pathDetail.value = data;
            if (graphView && data && Array.isArray(data.path_node_ids)) {
              graphView.setExactChain(data.path_node_ids, data.path_edge_ids || []);
            }
          } catch (err) {
            showToast('最短路径回溯失败: ' + err.message, 'error');
          } finally {
            pathLoading.value = false;
          }
        }
      }

      function closeDrawer() {
        drawerOpen.value = false;
        selectedNode.value = null;
        pathDetail.value = null;
        if (graphView) {
          graphView.clearSelection();
        }
      }

      function applyGraphFilters() {
        if (!graphView) return;
        graphView.applyFilters(onlyAffected.value, depthLimit.value);
      }

      function jumpToGraphNode(nodeId) {
        switchView('graph');
        nextTick(() => {
          setTimeout(() => {
            if (graphView) {
              graphView.resize();
              graphView.focusNode(nodeId);
            }
          }, 120);
        });
      }

      // Navigation
      function switchView(view) {
        activeView.value = view;
        nextTick(() => {
          if (view === 'graph' && graphView) {
            graphView.resize();
          } else if (view === 'remediation' && topKHubs.value.length > 0) {
            renderHubsChart();
          } else if (view === 'assets') {
            refreshAssetSubTab();
          } else if (view === 'benchmark' && benchmarkResults.value.length > 0) {
            renderBenchmarkCharts();
          }
        });
      }

      function switchAssetTab(tab) {
        assetTab.value = tab;
        refreshAssetSubTab();
      }

      function refreshAssetSubTab() {
        if (assetTab.value === 'projects') loadProjects();
        else if (assetTab.value === 'components') loadComponents(compQuery.page);
        else if (assetTab.value === 'dependencies') loadDependencies(depQuery.page);
        else if (assetTab.value === 'vulns') {
          loadVulnerabilities();
          loadScans();
        }
      }

      function renderHubsChart() {
        if (!hubsChartHost.value || !window.VulnChartsView) return;
        window.VulnChartsView.renderTopKHubs(hubsChartHost.value, topKHubs.value, (hub) => {
          jumpToGraphNode(hub.id);
        });
      }

      function renderBenchmarkCharts() {
        if (!window.VulnChartsView || !benchmarkResults.value.length) return;
        if (benchMemHost.value) {
          window.VulnChartsView.renderBenchmarkMemory(benchMemHost.value, benchmarkResults.value);
        }
        if (benchLatHost.value) {
          window.VulnChartsView.renderBenchmarkLatency(benchLatHost.value, benchmarkResults.value);
        }
      }

      // Auth handlers
      async function handleLogin() {
        authLoading.value = true;
        try {
          const data = await apiFetch('/api/auth/login', {
            method: 'POST',
            body: { username: loginForm.username, password: loginForm.password }
          });
          token.value = data.token;
          localStorage.setItem(TOKEN_KEY, data.token);
          user.value = { user_id: data.user_id, username: data.username, role: data.role };
          loginForm.password = '';
          showToast('登录成功，欢迎回来 ' + data.username, 'success');
          await bootstrapWorkspace();
        } catch (err) {
          showToast(err.message || '登录失败', 'error');
        } finally {
          authLoading.value = false;
        }
      }

      function handleLogout(silent) {
        token.value = '';
        user.value = null;
        localStorage.removeItem(TOKEN_KEY);
        analysisResult.value = null;
        closeDrawer();
        if (graphView) {
          graphView.destroy();
          graphView = null;
        }
        if (window.VulnChartsView) {
          window.VulnChartsView.disposeAll();
        }
        if (!silent) {
          showToast('已退出登录', 'info');
        }
      }

      // Data loaders
      async function loadProjects() {
        const list = await apiFetch('/api/projects');
        projects.value = Array.isArray(list) ? list : [];
        if (projects.value.length > 0 && !projects.value.some(p => p.project_key === currentProject.value)) {
          currentProject.value = projects.value[0].project_key;
        }
      }

      async function loadGlobalGraph() {
        if (!currentProject.value) return;
        const data = await apiFetch('/api/graph/global?project=' + encodeURIComponent(currentProject.value));
        graphStats.value = data.stats || graphStats.value;
        globalNodes.value = Array.isArray(data.nodes) ? data.nodes : [];
        globalLinks.value = Array.isArray(data.links) ? data.links : [];
        nextTick(() => {
          ensureGraphView();
          if (graphView && !analysisResult.value) {
            graphView.setData(globalNodes.value, globalLinks.value, { hasAnalysis: false });
          }
        });
      }

      async function loadVulnerabilities() {
        if (!currentProject.value) return;
        const url = '/api/vulnerabilities?project=' + encodeURIComponent(currentProject.value) +
          '&q=' + encodeURIComponent(vulnSearch.value || '');
        const list = await apiFetch(url);
        vulns.value = Array.isArray(list) ? list : [];
      }

      async function loadSuggestComponents() {
        if (!currentProject.value) return;
        try {
          const data = await apiFetch('/api/components?project=' + encodeURIComponent(currentProject.value) + '&q=&page=1&size=100');
          allComponentsForSuggest.value = (data && Array.isArray(data.items)) ? data.items : [];
        } catch (_) {
          allComponentsForSuggest.value = [];
        }
      }

      async function loadComponents(page) {
        if (!currentProject.value) return;
        compQuery.page = page || 1;
        const url = '/api/components?project=' + encodeURIComponent(currentProject.value) +
          '&q=' + encodeURIComponent(compQuery.q || '') +
          '&page=' + compQuery.page + '&size=' + compQuery.size;
        const data = await apiFetch(url);
        compState.total = (data && data.total) || 0;
        compState.items = (data && Array.isArray(data.items)) ? data.items : [];
      }

      async function loadDependencies(page) {
        if (!currentProject.value) return;
        depQuery.page = page || 1;
        const url = '/api/dependencies?project=' + encodeURIComponent(currentProject.value) +
          '&q=' + encodeURIComponent(depQuery.q || '') +
          '&page=' + depQuery.page + '&size=' + depQuery.size;
        const data = await apiFetch(url);
        depState.total = (data && data.total) || 0;
        depState.items = (data && Array.isArray(data.items)) ? data.items : [];
      }

      async function loadScans() {
        if (!currentProject.value) return;
        const list = await apiFetch('/api/scans?project=' + encodeURIComponent(currentProject.value));
        scans.value = Array.isArray(list) ? list : [];
      }

      async function bootstrapWorkspace() {
        await loadProjects();
        await Promise.all([
          loadGlobalGraph(),
          loadVulnerabilities(),
          loadSuggestComponents(),
          loadScans()
        ]);
      }

      async function onProjectChange() {
        analysisResult.value = null;
        onlyAffected.value = false;
        searchQuery.value = '';
        closeDrawer();
        try {
          await Promise.all([
            loadGlobalGraph(),
            loadVulnerabilities(),
            loadSuggestComponents(),
            loadScans()
          ]);
          if (activeView.value === 'assets') {
            refreshAssetSubTab();
          }
        } catch (err) {
          showToast('切换项目失败: ' + err.message, 'error');
        }
      }

      function selectAndOpenProject(key) {
        currentProject.value = key;
        onProjectChange();
        switchView('graph');
      }

      // Search & Analysis
      function setSearchType(type) {
        searchType.value = type;
        searchQuery.value = '';
        showSuggest.value = false;
      }

      function selectSuggestion(item) {
        searchQuery.value = item.value;
        showSuggest.value = false;
      }

      function delayCloseSuggest() {
        setTimeout(() => { showSuggest.value = false; }, 160);
      }

      async function runAnalysis() {
        const q = (searchQuery.value || '').trim();
        if (!q) {
          showToast('请输入 CVE 编号或组件@版本', 'error');
          return;
        }
        analyzing.value = true;
        closeDrawer();
        try {
          const data = await apiFetch('/api/analyze/propagate', {
            method: 'POST',
            body: {
              project: currentProject.value,
              query_type: searchType.value,
              query_value: q,
              prune_dev: pruneDev.value
            }
          });
          analysisResult.value = data;
          depthLimit.value = Math.max(1, Number((data.summary && data.summary.max_depth) || 1));
          nextTick(() => {
            ensureGraphView();
            if (graphView) {
              graphView.setData(data.nodes || [], data.links || [], {
                hasAnalysis: true,
                onlyAffected: onlyAffected.value,
                maxDepth: depthLimit.value
              });
            }
            if (activeView.value === 'remediation') {
              renderHubsChart();
            }
          });
          loadScans();
          showToast('追踪完成：VPSS ' + Number((data.summary && data.summary.vpss_score) || 0).toFixed(2), 'success');
        } catch (err) {
          showToast('追踪失败: ' + err.message, 'error');
        } finally {
          analyzing.value = false;
        }
      }

      function onPruneDevToggle() {
        if (analysisResult.value) {
          runAnalysis();
        }
      }

      function resetToGlobalView() {
        analysisResult.value = null;
        onlyAffected.value = false;
        closeDrawer();
        if (graphView) {
          graphView.setData(globalNodes.value, globalLinks.value, { hasAnalysis: false });
          graphView.resetView();
        }
      }

      function downloadExportByScanId(scanId) {
        if (!scanId) return;
        const url = '/api/analyze/export?scan_id=' + encodeURIComponent(scanId) + '&token=' + encodeURIComponent(token.value);
        const a = document.createElement('a');
        a.href = url;
        a.download = 'impact_report_' + scanId + '.csv';
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
      }

      function exportCsvReport() {
        if (!analysisResult.value) return;
        downloadExportByScanId(analysisResult.value.scan_id);
      }

      function reInspectScan(scanRow) {
        searchType.value = scanRow.query_type;
        searchQuery.value = scanRow.query_target;
        pruneDev.value = !!scanRow.prune_dev;
        switchView('graph');
        nextTick(() => runAnalysis());
      }

      // Project Import & OSV Sync
      function suggestProjectMetaFromFile(file) {
        if (!file) return;
        const baseName = file.name.replace(/(\.cdx)?\.(json|lock|csv)$/i, '');
        if (!importForm.name) {
          importForm.name = file.name;
        }
        if (!importForm.project_key) {
          const slug = baseName.toLowerCase().replace(/[^a-z0-9_-]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 48);
          if (slug) importForm.project_key = slug;
        }
      }

      function onSingleFileChange(e) {
        importForm.file = (e.target && e.target.files && e.target.files[0]) || null;
        suggestProjectMetaFromFile(importForm.file);
      }

      function onSingleFileDrop(e) {
        dropActive.value = false;
        const file = (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0]) || null;
        if (!file) return;
        importForm.file = file;
        suggestProjectMetaFromFile(file);
        showToast('已载入文件: ' + file.name, 'info');
      }

      function onCsvFilesDrop(e) {
        dropActive.value = false;
        const files = Array.from((e.dataTransfer && e.dataTransfer.files) || []);
        if (!files.length) return;
        let matched = 0;
        for (const f of files) {
          const lower = f.name.toLowerCase();
          if (lower.includes('node')) { importForm.nodes_file = f; matched++; }
          else if (lower.includes('edge')) { importForm.edges_file = f; matched++; }
          else if (lower.includes('vuln')) { importForm.vulns_file = f; matched++; }
        }
        if (matched > 0) {
          showToast('已载入 ' + matched + ' 个 CSV 文件', 'info');
        } else {
          showToast('请拖入包含 nodes / edges / vulns 命名的 CSV 文件', 'error');
        }
      }

      async function importProject() {
        if (!importForm.project_key) {
          showToast('请填写项目标识 project_key', 'error');
          return;
        }
        const fd = new FormData();
        fd.append('project_key', importForm.project_key);
        fd.append('name', importForm.name || importForm.project_key);
        fd.append('description', importForm.description || '');
        fd.append('overwrite', importForm.overwrite ? 'true' : 'false');

        if (importForm.mode === 'single') {
          if (!importForm.file) {
            showToast('请选择要上传的锁文件或 CycloneDX JSON', 'error');
            return;
          }
          fd.append('file', importForm.file);
        } else {
          if (!importForm.nodes_file || !importForm.edges_file) {
            showToast('请至少选择 nodes.csv 与 edges.csv', 'error');
            return;
          }
          fd.append('nodes_file', importForm.nodes_file);
          fd.append('edges_file', importForm.edges_file);
          if (importForm.vulns_file) {
            fd.append('vulns_file', importForm.vulns_file);
          }
        }

        importing.value = true;
        try {
          const data = await apiFetch('/api/projects/import', {
            method: 'POST',
            body: fd
          });
          showToast('导入成功：' + data.comp_count + ' 组件 / ' + data.edge_count + ' 依赖 / ' + data.vuln_count + ' 漏洞', 'success');
          currentProject.value = data.project_key;
          importForm.project_key = '';
          importForm.name = '';
          importForm.description = '';
          importForm.file = null;
          await bootstrapWorkspace();
        } catch (err) {
          showToast('导入失败: ' + err.message, 'error');
        } finally {
          importing.value = false;
        }
      }

      async function deleteProject(key) {
        if (!window.confirm('确认级联删除项目 "' + key + '" 及其全部资产数据？')) return;
        try {
          await apiFetch('/api/projects/' + encodeURIComponent(key), { method: 'DELETE' });
          showToast('项目已删除: ' + key, 'success');
          await loadProjects();
          if (currentProject.value === key && projects.value.length) {
            currentProject.value = projects.value[0].project_key;
          }
          await onProjectChange();
        } catch (err) {
          showToast('删除项目失败: ' + err.message, 'error');
        }
      }

      async function syncOsv(key) {
        syncingOsvKey.value = key;
        try {
          const data = await apiFetch('/api/projects/' + encodeURIComponent(key) + '/sync-osv', {
            method: 'POST'
          });
          showToast('OSV.dev 同步完成：扫描 ' + data.queried_components + ' 组件，命中 ' + data.matched_vulns + ' 条漏洞', 'success');
          await loadProjects();
          if (key === currentProject.value) {
            await Promise.all([loadGlobalGraph(), loadVulnerabilities()]);
          }
        } catch (err) {
          showToast('OSV 同步失败: ' + err.message, 'error');
        } finally {
          syncingOsvKey.value = '';
        }
      }

      // CRUD: Components
      async function addComponent() {
        try {
          await apiFetch('/api/components', {
            method: 'POST',
            body: {
              project: currentProject.value,
              name: compForm.name,
              version: compForm.version,
              ecosystem: compForm.ecosystem
            }
          });
          compForm.name = '';
          compForm.version = '';
          showToast('组件新增成功', 'success');
          await Promise.all([loadComponents(1), loadProjects(), loadGlobalGraph(), loadSuggestComponents()]);
        } catch (err) {
          showToast('新增组件失败: ' + err.message, 'error');
        }
      }

      async function deleteComponent(id) {
        if (!window.confirm('确认删除组件 #' + id + '？（相关依赖边与漏洞将级联删除）')) return;
        try {
          await apiFetch('/api/components/' + id, { method: 'DELETE' });
          showToast('组件已删除', 'success');
          await Promise.all([loadComponents(compQuery.page), loadProjects(), loadGlobalGraph(), loadSuggestComponents()]);
        } catch (err) {
          showToast('删除组件失败: ' + err.message, 'error');
        }
      }

      // CRUD: Dependencies
      async function addDependency() {
        try {
          await apiFetch('/api/dependencies', {
            method: 'POST',
            body: {
              project: currentProject.value,
              src_id: Number(depForm.src_id),
              dst_id: Number(depForm.dst_id),
              dep_scope: depForm.dep_scope
            }
          });
          depForm.src_id = '';
          depForm.dst_id = '';
          showToast('依赖边新增成功', 'success');
          await Promise.all([loadDependencies(1), loadProjects(), loadGlobalGraph()]);
        } catch (err) {
          showToast('新增依赖边失败: ' + err.message, 'error');
        }
      }

      async function deleteDependency(id) {
        if (!window.confirm('确认删除依赖边 #' + id + '？')) return;
        try {
          await apiFetch('/api/dependencies/' + id, { method: 'DELETE' });
          showToast('依赖边已删除', 'success');
          await Promise.all([loadDependencies(depQuery.page), loadProjects(), loadGlobalGraph()]);
        } catch (err) {
          showToast('删除依赖边失败: ' + err.message, 'error');
        }
      }

      // CRUD: Vulnerabilities
      async function addVulnerability() {
        try {
          await apiFetch('/api/vulnerabilities', {
            method: 'POST',
            body: {
              project: currentProject.value,
              component_id: Number(vulnForm.component_id),
              cve_id: vulnForm.cve_id,
              cvss_score: Number(vulnForm.cvss_score || 0),
              severity: vulnForm.severity,
              fixed_version: vulnForm.fixed_version || '',
              description: vulnForm.description || ''
            }
          });
          vulnForm.cve_id = '';
          vulnForm.fixed_version = '';
          vulnForm.description = '';
          showToast('漏洞记录录入成功', 'success');
          await Promise.all([loadVulnerabilities(), loadProjects(), loadGlobalGraph()]);
        } catch (err) {
          showToast('录入漏洞失败: ' + err.message, 'error');
        }
      }

      async function deleteVulnerability(id) {
        if (!window.confirm('确认删除漏洞记录 #' + id + '？')) return;
        try {
          await apiFetch('/api/vulnerabilities/' + id, { method: 'DELETE' });
          showToast('漏洞记录已删除', 'success');
          await Promise.all([loadVulnerabilities(), loadProjects(), loadGlobalGraph()]);
        } catch (err) {
          showToast('删除漏洞失败: ' + err.message, 'error');
        }
      }

      // Benchmark
      async function runBenchmark() {
        const scales = selectedScales.value.slice().sort((a, b) => a - b);
        if (!scales.length) return;
        benchmarking.value = true;
        try {
          const data = await apiFetch('/api/benchmark/run', {
            method: 'POST',
            body: { scales }
          });
          benchmarkResults.value = Array.isArray(data) ? data : [];
          nextTick(() => renderBenchmarkCharts());
          showToast('基准压测完成，共测试 ' + benchmarkResults.value.length + ' 组规模', 'success');
        } catch (err) {
          showToast('基准压测失败: ' + err.message, 'error');
        } finally {
          benchmarking.value = false;
        }
      }

      function exportBenchChart(key, filename) {
        if (window.VulnChartsView) {
          const ok = window.VulnChartsView.exportChartPng(key, filename);
          if (ok) showToast('已导出白底高清 PNG: ' + filename, 'success');
        }
      }

      // Resize listener
      function handleResize() {
        if (graphView && activeView.value === 'graph') {
          graphView.resize();
        }
        if (window.VulnChartsView) {
          window.VulnChartsView.resizeAll();
        }
      }

      onMounted(async () => {
        window.addEventListener('resize', handleResize);
        if (token.value) {
          try {
            const me = await apiFetch('/api/auth/me');
            user.value = me;
            await bootstrapWorkspace();
          } catch (_) {
            handleLogout(true);
          }
        }
      });

      onBeforeUnmount(() => {
        window.removeEventListener('resize', handleResize);
        if (graphView) {
          graphView.destroy();
          graphView = null;
        }
        if (window.VulnChartsView) {
          window.VulnChartsView.disposeAll();
        }
      });

      return {
        token, user, authLoading, loginForm, handleLogin, handleLogout, isAdmin,
        activeView, viewTitle, switchView, assetTab, switchAssetTab,
        projects, currentProject, currentProjectMeta, onProjectChange, selectAndOpenProject,
        toasts,
        graphHost, hubsChartHost, benchMemHost, benchLatHost,
        graphStats, analysisResult, analyzing, summary,
        searchType, setSearchType, searchQuery, showSuggest, filteredSuggestions, selectSuggestion, delayCloseSuggest,
        pruneDev, onPruneDevToggle, onlyAffected, depthLimit, maxSliderDepth, applyGraphFilters,
        runAnalysis, resetToGlobalView, exportCsvReport, downloadExportByScanId, reInspectScan,
        drawerOpen, selectedNode, pathDetail, pathLoading, closeDrawer, jumpToGraphNode,
        remediationLevels, topKHubs,
        compQuery, compState, compForm, compTotalPages, loadComponents, addComponent, deleteComponent,
        depQuery, depState, depForm, depTotalPages, loadDependencies, addDependency, deleteDependency,
        vulns, vulnSearch, vulnForm, loadVulnerabilities, addVulnerability, deleteVulnerability,
        scans, loadScans,
        importForm, importing, dropActive, onSingleFileChange, onSingleFileDrop, onCsvFilesDrop, importProject, deleteProject,
        syncingOsvKey, syncOsv,
        availableScales, selectedScales, benchmarking, benchmarkResults, runBenchmark, exportBenchChart,
        statusBadgeClass, severityBadgeClass, formatBytes
      };
    }
  }).mount('#app');
})();
