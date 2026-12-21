/* VulnRipple - ECharts White-Theme Visualization Helper */
(function (global) {
  'use strict';

  const charts = {
    hubs: null,
    benchMem: null,
    benchLatency: null
  };

  function escHtml(s) {
    return String(s == null ? '' : s)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function ensureChart(key, el) {
    if (!el || !global.echarts) return null;
    if (charts[key] && charts[key].getDom() !== el) {
      charts[key].dispose();
      charts[key] = null;
    }
    if (!charts[key]) {
      charts[key] = global.echarts.init(el, null, { renderer: 'canvas' });
    }
    return charts[key];
  }

  function renderTopKHubs(el, hubs, onBarClick) {
    const chart = ensureChart('hubs', el);
    if (!chart) return;

    const list = Array.isArray(hubs) ? hubs.slice().reverse() : [];
    const labels = list.map(function (h) { return h.label; });
    const values = list.map(function (h) { return h.downstream_cnt; });

    const option = {
      backgroundColor: '#ffffff',
      tooltip: {
        trigger: 'axis',
        axisPointer: { type: 'shadow' },
        backgroundColor: '#ffffff',
        borderColor: '#e2e8f0',
        borderWidth: 1,
        textStyle: { color: '#0f172a', fontSize: 12 },
        formatter: function (params) {
          if (!params || !params.length) return '';
          const idx = params[0].dataIndex;
          const item = list[idx];
          if (!item) return '';
          return '<div style="font-family:monospace;font-weight:600;margin-bottom:4px;">' + escHtml(item.label) + '</div>' +
            '<div>传播深度: <b>' + Number(item.depth || 0) + '</b> 跳</div>' +
            '<div>下游波及组件: <b style="color:#dc2626">' + Number(item.downstream_cnt || 0) + '</b> 个</div>' +
            '<div>波及占比: <b>' + Number(item.impact_share_pct || 0).toFixed(1) + '%</b></div>' +
            '<div style="color:#2563eb;margin-top:4px;font-size:11px;">点击柱条在图谱中定位该枢纽</div>';
        }
      },
      grid: {
        left: 16,
        right: 48,
        top: 16,
        bottom: 24,
        containLabel: true
      },
      xAxis: {
        type: 'value',
        name: '下游波及组件数',
        nameLocation: 'middle',
        nameGap: 20,
        nameTextStyle: { color: '#64748b', fontSize: 11 },
        axisLine: { show: false },
        axisLabel: { color: '#64748b', fontSize: 11 },
        splitLine: { lineStyle: { color: '#f1f5f9', type: 'dashed' } }
      },
      yAxis: {
        type: 'category',
        data: labels,
        axisLine: { lineStyle: { color: '#e2e8f0' } },
        axisTick: { show: false },
        axisLabel: {
          color: '#1e293b',
          fontSize: 11.5,
          fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Consolas, monospace',
          width: 170,
          overflow: 'truncate'
        }
      },
      series: [
        {
          name: '下游波及',
          type: 'bar',
          barMaxWidth: 22,
          data: values,
          cursor: 'pointer',
          itemStyle: {
            borderRadius: [0, 5, 5, 0],
            color: function (params) {
              const item = list[params.dataIndex];
              if (!item) return '#ea580c';
              return item.depth === 1 ? '#dc2626' : (item.depth === 2 ? '#ea580c' : '#d97706');
            }
          },
          label: {
            show: true,
            position: 'right',
            color: '#475569',
            fontSize: 11,
            formatter: function (params) {
              const item = list[params.dataIndex];
              return item ? (item.downstream_cnt + ' (' + Number(item.impact_share_pct || 0).toFixed(0) + '%)') : params.value;
            }
          }
        }
      ]
    };

    chart.setOption(option, true);
    chart.off('click');
    if (typeof onBarClick === 'function') {
      chart.on('click', function (params) {
        const item = list[params.dataIndex];
        if (item) {
          onBarClick(item);
        }
      });
    }
    chart.resize();
  }

  function renderBenchmarkMemory(el, points) {
    const chart = ensureChart('benchMem', el);
    if (!chart) return;

    const list = Array.isArray(points) ? points : [];
    const xData = list.map(function (p) { return p.scale_v.toLocaleString(); });
    const adjListMB = list.map(function (p) { return Number((p.adj_list_bytes / (1024 * 1024)).toFixed(3)); });
    const adjMatMB = list.map(function (p) { return Number((p.adj_matrix_bytes / (1024 * 1024)).toFixed(3)); });

    const option = {
      backgroundColor: '#ffffff',
      title: {
        text: '空间复杂度：双邻接表 vs 稠密邻接矩阵',
        left: 'center',
        top: 6,
        textStyle: { color: '#0f172a', fontSize: 13.5, fontWeight: 600 }
      },
      tooltip: {
        trigger: 'axis',
        backgroundColor: '#ffffff',
        borderColor: '#e2e8f0',
        textStyle: { color: '#0f172a', fontSize: 12 },
        formatter: function (params) {
          if (!params || !params.length) return '';
          const idx = params[0].dataIndex;
          const pt = list[idx];
          if (!pt) return '';
          const ratio = pt.adj_list_bytes > 0 ? (pt.adj_matrix_bytes / pt.adj_list_bytes).toFixed(1) : '-';
          return '<div style="font-weight:600;margin-bottom:4px;">V = ' + pt.scale_v.toLocaleString() + ', E ≈ ' + pt.scale_e.toLocaleString() + '</div>' +
            '<div><span style="color:#2563eb">●</span> 双索引邻接表: <b>' + (pt.adj_list_bytes / (1024 * 1024)).toFixed(2) + ' MB</b></div>' +
            '<div><span style="color:#dc2626">●</span> 邻接矩阵: <b>' + (pt.adj_matrix_bytes / (1024 * 1024)).toFixed(2) + ' MB</b></div>' +
            '<div style="color:#16a34a;margin-top:4px;font-size:11px;">矩阵内存为邻接表的 ' + ratio + ' 倍</div>';
        }
      },
      legend: {
        bottom: 4,
        textStyle: { color: '#475569', fontSize: 12 }
      },
      grid: { left: 60, right: 24, top: 48, bottom: 72 },
      xAxis: {
        type: 'category',
        name: '顶点数 V',
        nameLocation: 'middle',
        nameGap: 26,
        nameTextStyle: { color: '#64748b', fontSize: 11 },
        data: xData,
        axisLine: { lineStyle: { color: '#cbd5e1' } },
        axisLabel: { color: '#475569', fontSize: 11 }
      },
      yAxis: {
        type: 'log',
        min: 0.05,
        name: '内存占用 (MB, 对数)',
        nameTextStyle: { color: '#64748b', fontSize: 11 },
        axisLabel: { color: '#475569', fontSize: 11 },
        splitLine: { lineStyle: { color: '#f1f5f9', type: 'dashed' } }
      },
      series: [
        {
          name: '双索引邻接表 (O(V+E))',
          type: 'bar',
          barMaxWidth: 26,
          data: adjListMB,
          itemStyle: { color: '#2563eb', borderRadius: [4, 4, 0, 0] }
        },
        {
          name: '稠密邻接矩阵 (O(V²))',
          type: 'bar',
          barMaxWidth: 26,
          data: adjMatMB,
          itemStyle: { color: '#dc2626', borderRadius: [4, 4, 0, 0] }
        }
      ]
    };

    chart.setOption(option, true);
    chart.resize();
  }

  function renderBenchmarkLatency(el, points) {
    const chart = ensureChart('benchLatency', el);
    if (!chart) return;

    const list = Array.isArray(points) ? points : [];
    const xData = list.map(function (p) { return p.scale_v.toLocaleString(); });
    const fwdUs = list.map(function (p) { return Number(p.forward_scan_us || 0); });
    const revUs = list.map(function (p) { return Number(p.reverse_bfs_us || 0); });

    const option = {
      backgroundColor: '#ffffff',
      title: {
        text: '时间复杂度：正向全图扫描 vs 逆向邻接表 BFS',
        left: 'center',
        top: 6,
        textStyle: { color: '#0f172a', fontSize: 13.5, fontWeight: 600 }
      },
      tooltip: {
        trigger: 'axis',
        backgroundColor: '#ffffff',
        borderColor: '#e2e8f0',
        textStyle: { color: '#0f172a', fontSize: 12 },
        formatter: function (params) {
          if (!params || !params.length) return '';
          const idx = params[0].dataIndex;
          const pt = list[idx];
          if (!pt) return '';
          const speedup = pt.reverse_bfs_us > 0 ? (pt.forward_scan_us / pt.reverse_bfs_us).toFixed(1) : '-';
          return '<div style="font-weight:600;margin-bottom:4px;">V = ' + pt.scale_v.toLocaleString() + ', E ≈ ' + pt.scale_e.toLocaleString() + '</div>' +
            '<div><span style="color:#ea580c">●</span> 正向全图多轮扫描: <b>' + Number(pt.forward_scan_us).toFixed(1) + ' µs</b></div>' +
            '<div><span style="color:#16a34a">●</span> 逆向邻接表 BFS: <b>' + Number(pt.reverse_bfs_us).toFixed(1) + ' µs</b></div>' +
            '<div style="color:#2563eb;margin-top:4px;font-size:11px;">逆向加速比: ' + speedup + 'x</div>';
        }
      },
      legend: {
        bottom: 4,
        textStyle: { color: '#475569', fontSize: 12 }
      },
      grid: { left: 64, right: 24, top: 48, bottom: 72 },
      xAxis: {
        type: 'category',
        name: '顶点数 V',
        nameLocation: 'middle',
        nameGap: 26,
        nameTextStyle: { color: '#64748b', fontSize: 11 },
        data: xData,
        axisLine: { lineStyle: { color: '#cbd5e1' } },
        axisLabel: { color: '#475569', fontSize: 11 }
      },
      yAxis: {
        type: 'value',
        name: '追踪耗时 (µs)',
        nameTextStyle: { color: '#64748b', fontSize: 11 },
        axisLabel: { color: '#475569', fontSize: 11 },
        splitLine: { lineStyle: { color: '#f1f5f9', type: 'dashed' } }
      },
      series: [
        {
          name: '正向全图多轮扫描',
          type: 'line',
          smooth: true,
          symbolSize: 7,
          data: fwdUs,
          lineStyle: { color: '#ea580c', width: 2.5 },
          itemStyle: { color: '#ea580c' }
        },
        {
          name: '逆向邻接表 BFS',
          type: 'line',
          smooth: true,
          symbolSize: 7,
          data: revUs,
          lineStyle: { color: '#16a34a', width: 2.5 },
          itemStyle: { color: '#16a34a' }
        }
      ]
    };

    chart.setOption(option, true);
    chart.resize();
  }

  function exportChartPng(key, filename) {
    const chart = charts[key];
    if (!chart) return false;
    const url = chart.getDataURL({
      type: 'png',
      pixelRatio: 2,
      backgroundColor: '#ffffff'
    });
    const a = document.createElement('a');
    a.href = url;
    a.download = filename || (key + '.png');
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    return true;
  }

  function resizeAll() {
    Object.keys(charts).forEach(function (k) {
      if (charts[k]) charts[k].resize();
    });
  }

  function disposeAll() {
    Object.keys(charts).forEach(function (k) {
      if (charts[k]) {
        charts[k].dispose();
        charts[k] = null;
      }
    });
  }

  global.VulnChartsView = {
    renderTopKHubs: renderTopKHubs,
    renderBenchmarkMemory: renderBenchmarkMemory,
    renderBenchmarkLatency: renderBenchmarkLatency,
    exportChartPng: exportChartPng,
    resizeAll: resizeAll,
    disposeAll: disposeAll
  };
})(window);
