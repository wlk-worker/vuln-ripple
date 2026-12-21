/* VulnRipple - ForceGraph 2D Canvas Renderer (White Minimalist Obsidian Style) */
(function (global) {
  'use strict';

  const COLORS = {
    SOURCE: '#dc2626',
    DIRECT: '#ea580c',
    TRANSITIVE: '#d97706',
    SAFE: '#cbd5e1',
    SAFE_VULN_STROKE: '#3b82f6',
    EDGE_NORMAL: '#cbd5e1',
    EDGE_PROP: 'rgba(220, 38, 38, 0.42)',
    EDGE_ACTIVE: '#dc2626',
    EDGE_PRUNED: '#94a3b8',
    DIM_NODE: 'rgba(203, 213, 225, 0.15)',
    DIM_EDGE: 'rgba(148, 163, 184, 0.15)',
    LABEL_TEXT: '#0f172a',
    LABEL_HALO: 'rgba(255, 255, 255, 0.94)'
  };

  function getId(ref) {
    return (ref && typeof ref === 'object') ? ref.id : ref;
  }

  function statusColor(status) {
    if (status === 'SOURCE') return COLORS.SOURCE;
    if (status === 'DIRECT') return COLORS.DIRECT;
    if (status === 'TRANSITIVE') return COLORS.TRANSITIVE;
    return COLORS.SAFE;
  }

  function nodeRadius(node) {
    const deg = Number(node && node.in_degree ? node.in_degree : 0);
    return Math.sqrt(deg + 1) * 3.5 + 2.5;
  }

  class VulnGraphView {
    constructor(containerEl, options) {
      this.container = containerEl;
      this.options = options || {};
      this.graph = null;
      this.rawNodes = [];
      this.rawLinks = [];
      this.nodeMap = new Map();
      this.onlyAffected = false;
      this.maxDepth = 99;
      this.hasAnalysis = false;
      this.hoverNodeId = null;
      this.selectedNodeId = null;
      this.activeNodeIds = new Set();
      this.activeEdgeIds = new Set();
      this.activeChainPairs = new Set();
      this._init();
    }

    _init() {
      if (!this.container || typeof global.ForceGraph !== 'function') {
        return;
      }

      const self = this;
      this.graph = global.ForceGraph()(this.container)
        .backgroundColor('rgba(0,0,0,0)')
        .nodeId('id')
        .nodeRelSize(4)
        .cooldownTicks(120)
        .warmupTicks(35)
        .d3AlphaDecay(0.03)
        .d3VelocityDecay(0.32)
        .nodeVal(function (node) {
          const r = nodeRadius(node);
          return r * r * 0.25;
        })
        .nodeLabel(function (node) {
          const vulns = node.vuln_count ? (' · 漏洞数: ' + node.vuln_count) : '';
          const depth = (typeof node.depth === 'number' && node.depth >= 0) ? (' · 跳数: ' + node.depth) : '';
          const fix = node.fixed_version ? ('<br/><span style="color:#16a34a">建议升级: ' + self._esc(node.fixed_version) + '</span>') : '';
          return '<div style="background:#fff;border:1px solid #e2e8f0;border-radius:6px;padding:6px 9px;color:#0f172a;font-size:12px;box-shadow:0 4px 12px rgba(15,23,42,.08);line-height:1.45;">' +
            '<div style="font-weight:600;font-family:monospace;">' + self._esc(node.label || (node.name + '@' + node.version)) + '</div>' +
            '<div style="color:#64748b;font-size:11px;">' + self._esc(node.ecosystem || '') + ' · 入度 ' + (node.in_degree || 0) + ' / 出度 ' + (node.out_degree || 0) + vulns + depth + '</div>' +
            fix + '</div>';
        })
        .nodeCanvasObject(function (node, ctx, globalScale) {
          const r = nodeRadius(node);
          const spotlight = self.activeNodeIds.size > 0;
          const isHighlighted = !spotlight || self.activeNodeIds.has(node.id);
          const isFocus = (node.id === self.selectedNodeId) || (node.id === self.hoverNodeId);

          ctx.save();

          // Node circle
          ctx.beginPath();
          ctx.arc(node.x, node.y, r, 0, 2 * Math.PI, false);
          if (isHighlighted) {
            ctx.fillStyle = statusColor(node.status);
          } else {
            ctx.fillStyle = COLORS.DIM_NODE;
          }
          ctx.fill();

          // Stroke styling
          if (isHighlighted) {
            if (isFocus) {
              ctx.lineWidth = 2.4 / Math.max(globalScale, 0.7);
              ctx.strokeStyle = '#0f172a';
              ctx.stroke();
            } else if (node.status === 'SOURCE') {
              ctx.lineWidth = 2.0 / Math.max(globalScale, 0.7);
              ctx.strokeStyle = '#ffffff';
              ctx.stroke();
            } else if (node.status === 'SAFE' && node.vuln_count > 0) {
              ctx.lineWidth = 1.6 / Math.max(globalScale, 0.7);
              ctx.strokeStyle = COLORS.SAFE_VULN_STROKE;
              ctx.stroke();
            } else {
              ctx.lineWidth = 0.9 / Math.max(globalScale, 0.7);
              ctx.strokeStyle = 'rgba(255,255,255,0.85)';
              ctx.stroke();
            }
          }

          // LOD labels: show only when zoomed in >= 1.5, or SOURCE, or hovered/selected, or on active shortest chain
          const showLabel = (
            (globalScale >= 1.5 && isHighlighted) ||
            node.status === 'SOURCE' ||
            isFocus ||
            (spotlight && self.activeNodeIds.has(node.id))
          );

          if (showLabel) {
            const label = node.label || (node.name + '@' + node.version);
            const fontSize = Math.max(3.5, Math.min(13, 12 / Math.max(globalScale * 0.85, 0.55)));
            ctx.font = (node.status === 'SOURCE' || isFocus ? '600 ' : '500 ') + fontSize + 'px -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif';
            ctx.textAlign = 'center';
            ctx.textBaseline = 'top';
            const ly = node.y + r + 2.2 / Math.max(globalScale, 0.6);

            ctx.lineWidth = Math.max(1.5, 3.2 / Math.max(globalScale, 0.6));
            ctx.strokeStyle = COLORS.LABEL_HALO;
            ctx.lineJoin = 'round';
            ctx.strokeText(label, node.x, ly);

            ctx.fillStyle = isHighlighted ? COLORS.LABEL_TEXT : 'rgba(15, 23, 42, 0.25)';
            ctx.fillText(label, node.x, ly);
          }

          ctx.restore();
        })
        .nodePointerAreaPaint(function (node, color, ctx) {
          const r = nodeRadius(node) + 3;
          ctx.fillStyle = color;
          ctx.beginPath();
          ctx.arc(node.x, node.y, r, 0, 2 * Math.PI, false);
          ctx.fill();
        })
        .linkLineDash(function (link) {
          return link.is_pruned ? [4, 4] : null;
        })
        .linkColor(function (link) {
          const spotlight = self.activeNodeIds.size > 0;
          const onActive = self._isLinkOnActiveChain(link);
          if (spotlight) {
            if (onActive) return COLORS.EDGE_ACTIVE;
            return COLORS.DIM_EDGE;
          }
          if (link.is_pruned) return COLORS.EDGE_PRUNED;
          if (link.is_propagation_edge) return COLORS.EDGE_PROP;
          return COLORS.EDGE_NORMAL;
        })
        .linkWidth(function (link) {
          const spotlight = self.activeNodeIds.size > 0;
          if (spotlight && self._isLinkOnActiveChain(link)) {
            return 2.8;
          }
          if (link.is_propagation_edge) return 1.6;
          if (link.is_pruned) return 1.1;
          return 0.9;
        })
        .linkDirectionalArrowLength(function (link) {
          const spotlight = self.activeNodeIds.size > 0;
          if (spotlight && self._isLinkOnActiveChain(link)) return 5.5;
          if (link.is_propagation_edge) return 4;
          return 2.5;
        })
        .linkDirectionalArrowRelPos(1)
        .linkDirectionalArrowColor(function (link) {
          const spotlight = self.activeNodeIds.size > 0;
          if (spotlight) {
            return self._isLinkOnActiveChain(link) ? COLORS.EDGE_ACTIVE : COLORS.DIM_EDGE;
          }
          if (link.is_pruned) return COLORS.EDGE_PRUNED;
          if (link.is_propagation_edge) return COLORS.EDGE_ACTIVE;
          return '#94a3b8';
        })
        .linkDirectionalParticles(function (link) {
          if (self._isLinkOnActiveChain(link)) return 4;
          if (self.activeNodeIds.size > 0) return 0;
          if (link.is_propagation_edge && !link.is_pruned) return 2;
          return 0;
        })
        .linkDirectionalParticleSpeed(0.008)
        .linkDirectionalParticleWidth(function (link) {
          return self._isLinkOnActiveChain(link) ? 3.2 : 2.2;
        })
        .linkDirectionalParticleColor(function () {
          return COLORS.EDGE_ACTIVE;
        })
        .onNodeHover(function (node) {
          self.hoverNodeId = node ? node.id : null;
          self.container.style.cursor = node ? 'pointer' : 'grab';
          if (self.selectedNodeId === null) {
            if (node && typeof node.depth === 'number' && node.depth >= 0) {
              self._applyLocalParentChain(node.id);
            } else {
              self._clearActiveChain();
            }
          }
        })
        .onNodeClick(function (node) {
          if (!node) return;
          self.selectedNodeId = node.id;
          if (typeof node.depth === 'number' && node.depth >= 0) {
            self._applyLocalParentChain(node.id);
          } else {
            self.activeNodeIds = new Set([node.id]);
            self.activeEdgeIds = new Set();
            self.activeChainPairs = new Set();
          }
          if (typeof self.options.onNodeClick === 'function') {
            self.options.onNodeClick(Object.assign({}, node));
          }
        })
        .onBackgroundClick(function () {
          self.selectedNodeId = null;
          self._clearActiveChain();
          if (typeof self.options.onBackgroundClick === 'function') {
            self.options.onBackgroundClick();
          }
        });

      // Keep comfortable repulsion spacing
      const chargeForce = this.graph.d3Force('charge');
      if (chargeForce && typeof chargeForce.strength === 'function') {
        chargeForce.strength(-95);
      }

      this.resize();
    }

    _esc(s) {
      return String(s == null ? '' : s)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;');
    }

    _isLinkOnActiveChain(link) {
      if (this.activeEdgeIds.size > 0 && link.id != null && this.activeEdgeIds.has(link.id)) {
        return true;
      }
      if (this.activeChainPairs.size > 0) {
        const srcId = getId(link.source);
        const tgtId = getId(link.target);
        return this.activeChainPairs.has(srcId + '->' + tgtId);
      }
      return false;
    }

    _clearActiveChain() {
      this.activeNodeIds = new Set();
      this.activeEdgeIds = new Set();
      this.activeChainPairs = new Set();
    }

    _applyLocalParentChain(targetId) {
      const nodeSet = new Set();
      const pairSet = new Set();
      let curr = this.nodeMap.get(targetId);
      let guard = 0;
      while (curr && guard++ < 256) {
        nodeSet.add(curr.id);
        if (curr.parent_id != null && curr.parent_id >= 0 && curr.depth > 0) {
          pairSet.add(curr.parent_id + '->' + curr.id);
          curr = this.nodeMap.get(curr.parent_id);
        } else {
          break;
        }
      }
      this.activeNodeIds = nodeSet;
      this.activeEdgeIds = new Set();
      this.activeChainPairs = pairSet;
    }

    setExactChain(nodeIds, edgeIds) {
      this.activeNodeIds = new Set(Array.isArray(nodeIds) ? nodeIds : []);
      this.activeEdgeIds = new Set(Array.isArray(edgeIds) ? edgeIds : []);
      const pairSet = new Set();
      if (Array.isArray(nodeIds)) {
        for (let i = 0; i < nodeIds.length - 1; i++) {
          pairSet.add(nodeIds[i] + '->' + nodeIds[i + 1]);
        }
      }
      this.activeChainPairs = pairSet;
    }

    clearSelection() {
      this.selectedNodeId = null;
      this._clearActiveChain();
    }

    setData(nodes, links, opts) {
      opts = opts || {};
      this.hasAnalysis = !!opts.hasAnalysis;
      // Deep-clone plain objects so Vue reactive proxies never fight d3-force mutations
      this.rawNodes = (Array.isArray(nodes) ? nodes : []).map(function (n) {
        return {
          id: n.id,
          label: n.label || (n.name + '@' + n.version),
          name: n.name,
          version: n.version,
          ecosystem: n.ecosystem,
          in_degree: n.in_degree || 0,
          out_degree: n.out_degree || 0,
          vuln_count: n.vuln_count || 0,
          max_cvss: n.max_cvss || 0,
          fixed_version: n.fixed_version || '',
          depth: typeof n.depth === 'number' ? n.depth : -1,
          status: n.status || 'SAFE',
          parent_id: typeof n.parent_id === 'number' ? n.parent_id : -1
        };
      });
      this.rawLinks = (Array.isArray(links) ? links : []).map(function (l) {
        return {
          id: l.id,
          source: getId(l.source),
          target: getId(l.target),
          dep_src_id: l.dep_src_id,
          dep_dst_id: l.dep_dst_id,
          is_runtime: !!l.is_runtime,
          is_propagation_edge: !!l.is_propagation_edge,
          is_pruned: !!l.is_pruned
        };
      });

      this.nodeMap = new Map();
      for (const n of this.rawNodes) {
        this.nodeMap.set(n.id, n);
      }

      if (!opts.preserveSelection) {
        this.selectedNodeId = null;
        this._clearActiveChain();
      }

      this.applyFilters(opts.onlyAffected, opts.maxDepth);
    }

    applyFilters(onlyAffected, maxDepth) {
      if (typeof onlyAffected === 'boolean') this.onlyAffected = onlyAffected;
      if (typeof maxDepth === 'number') this.maxDepth = maxDepth;
      if (!this.graph) return;

      const visibleNodes = [];
      const visibleIds = new Set();

      for (const n of this.rawNodes) {
        const isAffected = (typeof n.depth === 'number' && n.depth >= 0);
        if (this.hasAnalysis) {
          if (this.onlyAffected && !isAffected) continue;
          if (isAffected && n.depth > this.maxDepth) continue;
        }
        visibleNodes.push(Object.assign({}, n));
        visibleIds.add(n.id);
      }

      const visibleLinks = [];
      for (const l of this.rawLinks) {
        const s = getId(l.source);
        const t = getId(l.target);
        if (visibleIds.has(s) && visibleIds.has(t)) {
          visibleLinks.push({
            id: l.id,
            source: s,
            target: t,
            dep_src_id: l.dep_src_id,
            dep_dst_id: l.dep_dst_id,
            is_runtime: l.is_runtime,
            is_propagation_edge: l.is_propagation_edge,
            is_pruned: l.is_pruned
          });
        }
      }

      this.graph.graphData({ nodes: visibleNodes, links: visibleLinks });

      const self = this;
      setTimeout(function () {
        if (self.graph) {
          self.graph.zoomToFit(350, 56);
        }
      }, 280);
    }

    focusNode(nodeId) {
      if (!this.graph) return;
      const gd = this.graph.graphData();
      const target = (gd.nodes || []).find(function (n) { return n.id === nodeId; });
      if (!target) return;
      this.selectedNodeId = target.id;
      if (typeof target.depth === 'number' && target.depth >= 0) {
        this._applyLocalParentChain(target.id);
      } else {
        this.activeNodeIds = new Set([target.id]);
        this.activeEdgeIds = new Set();
        this.activeChainPairs = new Set();
      }
      if (typeof target.x === 'number' && typeof target.y === 'number') {
        this.graph.centerAt(target.x, target.y, 450);
        this.graph.zoom(2.6, 450);
      }
    }

    resetView() {
      this.selectedNodeId = null;
      this._clearActiveChain();
      if (this.graph) {
        this.graph.zoomToFit(400, 56);
      }
    }

    resize() {
      if (!this.graph || !this.container) return;
      const rect = this.container.getBoundingClientRect();
      if (rect.width > 0 && rect.height > 0) {
        this.graph.width(rect.width).height(rect.height);
      }
    }

    destroy() {
      if (this.graph && typeof this.graph._destructor === 'function') {
        this.graph._destructor();
      }
      this.graph = null;
    }
  }

  global.VulnGraphView = VulnGraphView;
})(window);
