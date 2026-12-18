<script lang="ts">
  import { cockpitState, normalizeEdgeRelation, getNodeAlertKind, isLinesExceededAnomaly } from '../state/graphState.svelte';
  import { api } from '../lib/api';
  import type { AffiliationEdge, CveAnomalyRecord, SymbolBubble, TaskItem } from '../types/graph';
  import {
    X,
    FileCode2,
    FolderOpen,
    GitBranch,
    ArrowRight,
    ArrowLeft,
    ShieldAlert,
    Bug,
    Sparkles,
    BookOpen,
    Crosshair,
    CheckCircle2,
    Clock,
    Play,
    RefreshCw,
    Lock,
    Search,
    Layers,
    Copy,
    Check,
    Radio,
    Code2,
    Minimize2,
    Maximize2
  } from '@lucide/svelte';

  // Adjustable width state
  let drawerWidth = $state(396);
  let isResizing = $state(false);

  function startInspectorResize(e: PointerEvent) {
    e.preventDefault();
    isResizing = true;
    const startX = e.clientX;
    const startW = drawerWidth;

    function onPointerMove(ev: PointerEvent) {
      const delta = startX - ev.clientX;
      drawerWidth = Math.max(280, Math.min(Math.floor(window.innerWidth * 0.7), startW + delta));
    }

    function onPointerUp() {
      isResizing = false;
      window.removeEventListener('pointermove', onPointerMove);
      window.removeEventListener('pointerup', onPointerUp);
    }

    window.addEventListener('pointermove', onPointerMove);
    window.addEventListener('pointerup', onPointerUp);
  }

  const symbol = $derived(cockpitState.activeSymbol);
  const selectedFolder = $derived(cockpitState.selectedFolder);

  const nodeMap = $derived.by(() => {
    const map = new Map<string, SymbolBubble>();
    for (const n of cockpitState.graph.nodes) {
      map.set(n.id, n);
    }
    return map;
  });

  const folderNodes = $derived.by(() => {
    if (!selectedFolder) return [] as SymbolBubble[];
    return cockpitState.graph.nodes.filter((n) => (n.folder || n.cluster_id || 'root') === selectedFolder);
  });

  const isFolderMode = $derived(!symbol && Boolean(selectedFolder));

  // Symbol or Folder incident edges
  const incomingEdges = $derived.by(() => {
    const edges = cockpitState.graph.edges;
    if (symbol) {
      return edges.filter((e) => e.target === symbol.id);
    }
    if (selectedFolder) {
      return edges.filter((e) => {
        const s = nodeMap.get(e.source);
        const t = nodeMap.get(e.target);
        return s && t && (s.folder || s.cluster_id || 'root') !== selectedFolder && (t.folder || t.cluster_id || 'root') === selectedFolder;
      });
    }
    return [] as AffiliationEdge[];
  });

  const outgoingEdges = $derived.by(() => {
    const edges = cockpitState.graph.edges;
    if (symbol) {
      return edges.filter((e) => e.source === symbol.id);
    }
    if (selectedFolder) {
      return edges.filter((e) => {
        const s = nodeMap.get(e.source);
        const t = nodeMap.get(e.target);
        return s && t && (s.folder || s.cluster_id || 'root') === selectedFolder && (t.folder || t.cluster_id || 'root') !== selectedFolder;
      });
    }
    return [] as AffiliationEdge[];
  });

  const siblingSymbols = $derived.by(() => {
    if (!symbol?.file_path) return [] as SymbolBubble[];
    return cockpitState.graph.nodes
      .filter((n) => n.file_path === symbol.file_path && n.id !== symbol.id)
      .slice(0, 32);
  });

  const folderFiles = $derived.by(() => folderNodes.filter((n) => n.is_file || n.kind === 'File'));
  const folderClasses = $derived.by(() => folderNodes.filter((n) => n.is_class || n.kind === 'Class' || n.kind === 'Struct'));
  const folderTotalLoc = $derived.by(() => folderNodes.reduce((acc, n) => acc + (n.loc || n.lines_count || 0), 0));

  // Lazy AST comment extraction when active symbol has no preloaded docstring
  let lazyAstComment = $state('');
  let lazyLoadedForId = $state('');

  $effect(() => {
    const sym = cockpitState.activeSymbol;
    const fsVer = cockpitState.fsVersion;
    const cacheKey = sym ? `${sym.id}::${fsVer}` : '';
    if (!sym || sym.docstring || !sym.file_path || sym.is_file) {
      lazyAstComment = '';
      lazyLoadedForId = cacheKey;
      return;
    }
    if (lazyLoadedForId === cacheKey) return;
    lazyLoadedForId = cacheKey;
    api
      .getFileContent(sym.file_path)
      .then((res) => {
        if (res?.status !== 'ok' || !res.content || !sym.line_number) return;
        const lines = String(res.content).split('\n');
        const idx = Math.min(lines.length - 1, sym.line_number - 1);
        const out: string[] = [];
        for (let i = idx - 1; i >= 0 && i >= idx - 25; i--) {
          const t = lines[i].trim();
          if (!t) {
            if (out.length > 0) break;
            continue;
          }
          if (t.startsWith('#[') || t.startsWith('#![')) continue;
          if (t.startsWith('///') || t.startsWith('//!')) out.push(t.slice(3).trim());
          else if (t.startsWith('//')) out.push(t.slice(2).trim());
          else if (t.startsWith('*') || t.startsWith('/**') || t.startsWith('*/')) {
            const c = t.replace(/^\/?\*+\/?/, '').trim();
            if (c) out.push(c);
          } else if (t.startsWith('#')) out.push(t.slice(1).trim());
          else break;
        }
        lazyAstComment = out.reverse().join('\n');
      })
      .catch(() => {});
  });

  // Rich reconstructed signature for Functions / Methods / Classes
  const fullDeclaration = $derived.by(() => {
    if (!symbol) return '';
    if (symbol.methods && symbol.methods.length > 0 && !symbol.is_class && !symbol.is_file) {
      const m = symbol.methods[0];
      return `${m.is_async ? 'async ' : ''}fn ${m.name}(${m.args || ''})${m.returns ? ` -> ${m.returns}` : ''}`;
    }
    if (symbol.is_class) {
      return `${symbol.stereotype || 'class'} ${symbol.name}  // ${symbol.attributes?.length || 0} attributs, ${symbol.methods?.length || 0} méthodes`;
    }
    if (!symbol.is_file) {
      return `${symbol.stereotype || symbol.kind} ${symbol.name}()  // L${symbol.line_number || 1}`;
    }
    return '';
  });

  // Security alerts attached to active target, child symbols in the same file, or folder
  const activeAnomalies = $derived.by(() => {
    const out: CveAnomalyRecord[] = [];
    const seen = new Set<string>();
    const pushAll = (list?: CveAnomalyRecord[]) => {
      if (!list) return;
      for (const a of list) {
        if (cockpitState.isCweIgnored(a.rule_id, a.cve_id)) continue;
        const key = `${a.rule_id}:${a.line_number}:${a.message}`;
        if (!seen.has(key)) {
          seen.add(key);
          out.push(a);
        }
      }
    };
    if (symbol) {
      pushAll(symbol.anomalies);
      if (symbol.is_file && symbol.file_path) {
        for (const n of cockpitState.graph.nodes) {
          if (n.file_path === symbol.file_path) pushAll(n.anomalies);
        }
        for (const e of outgoingEdges) {
          const child = nodeMap.get(e.target);
          if (child) pushAll(child.anomalies);
        }
      }
      return out;
    }
    if (isFolderMode) {
      for (const n of folderNodes) pushAll(n.anomalies);
      return out;
    }
    return out;
  });

  const securityAnomalies = $derived.by(() => activeAnomalies.filter((a) => !isLinesExceededAnomaly(a)));
  const linesAnomalies = $derived.by(() => activeAnomalies.filter((a) => isLinesExceededAnomaly(a)));

  const hasSecurityAlert = $derived(
    securityAnomalies.length > 0 ||
      (Boolean(symbol?.has_security_violation) && linesAnomalies.length === 0 && getNodeAlertKind(symbol) === 'security') ||
      (Boolean(symbol?.is_file) && siblingSymbols.some((s) => s.has_security_violation && getNodeAlertKind(s) === 'security'))
  );

  const hasLinesAlert = $derived(
    linesAnomalies.length > 0 || (symbol ? getNodeAlertKind(symbol) === 'lines_exceeded' : false)
  );

  // Contrat modifiable depuis Aether (par dossier ou par fichier, scellé BLAKE3)
  const folderContractNode = $derived.by(() => {
    if (symbol) return symbol;
    if (selectedFolder) {
      return folderNodes.find((n) => n.metadata?.max_lines_limit || n.metadata?.blake3_hash) || folderNodes[0] || null;
    }
    return null;
  });

  const effectiveContractMaxLines = $derived(
    symbol?.metadata?.max_lines_limit ||
      folderContractNode?.metadata?.max_lines_limit ||
      300
  );

  let contractMaxLinesInput = $state(300);
  let contractSaveStatus = $state('');
  let contractSaving = $state(false);

  $effect(() => {
    contractMaxLinesInput = effectiveContractMaxLines;
    contractSaveStatus = '';
  });

  async function saveContractBudget(mode: 'file' | 'folder' | 'clear_file') {
    const folder = symbol?.folder || symbol?.cluster_id || selectedFolder || 'root';
    const filePath = symbol?.file_path;
    const limit = Math.max(10, Number(contractMaxLinesInput) || 300);
    contractSaving = true;
    contractSaveStatus = 'Scellement BLAKE3...';
    try {
      const payload: Parameters<typeof api.updateContract>[0] = {
        project_path: cockpitState.graph.project_path || '.',
        folder,
      };
      if (mode === 'file' && filePath) {
        payload.file_path = filePath;
        payload.file_max_lines = limit;
      } else if (mode === 'clear_file' && filePath) {
        payload.file_path = filePath;
        payload.clear_file_override = true;
      } else {
        payload.max_lines_per_file = limit;
      }
      const res = await api.updateContract(payload);
      if (res.status === 'ok') {
        if (res.graph) {
          cockpitState.setGraph(res.graph, true);
        }
        contractSaveStatus = `✓ Scellé BLAKE3 (${res.blake3_hash ? res.blake3_hash.slice(0, 8) : 'OK'})`;
      } else {
        contractSaveStatus = `Erreur: ${res.message}`;
      }
    } catch (e: any) {
      contractSaveStatus = String(e?.message || e || 'Erreur réseau');
    } finally {
      contractSaving = false;
      setTimeout(() => {
        contractSaveStatus = '';
      }, 3800);
    }
  }

  // Relations filter inside Flux tab
  let relationQuery = $state('');
  let relationTypeFilter = $state('all');

  const availableRelTypes = $derived.by(() => {
    const set = new Set<string>();
    for (const e of incomingEdges) set.add(normalizeEdgeRelation(e.relation || e.edge_type));
    for (const e of outgoingEdges) set.add(normalizeEdgeRelation(e.relation || e.edge_type));
    return Array.from(set);
  });

  const filteredIncoming = $derived.by(() => {
    const q = relationQuery.trim().toLowerCase();
    return incomingEdges.filter((e) => {
      const rel = normalizeEdgeRelation(e.relation || e.edge_type);
      if (relationTypeFilter !== 'all' && rel !== relationTypeFilter) return false;
      if (!q) return true;
      const n = nodeMap.get(e.source);
      return (
        e.source.toLowerCase().includes(q) ||
        (n?.name || '').toLowerCase().includes(q) ||
        rel.includes(q)
      );
    });
  });

  const filteredOutgoing = $derived.by(() => {
    const q = relationQuery.trim().toLowerCase();
    return outgoingEdges.filter((e) => {
      const rel = normalizeEdgeRelation(e.relation || e.edge_type);
      if (relationTypeFilter !== 'all' && rel !== relationTypeFilter) return false;
      if (!q) return true;
      const n = nodeMap.get(e.target);
      return (
        e.target.toLowerCase().includes(q) ||
        (n?.name || '').toLowerCase().includes(q) ||
        rel.includes(q)
      );
    });
  });

  // Mini-DAG top callers & callees (up to 5 each, with relation label)
  const miniInNodes = $derived.by(() => {
    const seen = new Set<string>();
    const res: { id: string; label: string; rel: string }[] = [];
    for (const e of incomingEdges) {
      if (seen.has(e.source)) continue;
      seen.add(e.source);
      const n = nodeMap.get(e.source);
      res.push({
        id: e.source,
        label: n?.name || e.source.split('::').pop()?.replace('file::', '') || e.source,
        rel: normalizeEdgeRelation(e.relation || e.edge_type),
      });
      if (res.length >= 5) break;
    }
    return res;
  });

  const miniOutNodes = $derived.by(() => {
    const seen = new Set<string>();
    const res: { id: string; label: string; rel: string }[] = [];
    for (const e of outgoingEdges) {
      if (seen.has(e.target)) continue;
      seen.add(e.target);
      const n = nodeMap.get(e.target);
      res.push({
        id: e.target,
        label: n?.name || e.target.split('::').pop()?.replace('file::', '') || e.target,
        rel: normalizeEdgeRelation(e.relation || e.edge_type),
      });
      if (res.length >= 5) break;
    }
    return res;
  });

  let mermaidCopied = $state(false);
  function copyMermaidDiagram() {
    const centerName = (symbol?.name || selectedFolder || 'Module').replace(/[^A-Za-z0-9_]/g, '_');
    let code = `classDiagram\n  class ${centerName} {\n`;
    if (symbol) {
      for (const a of symbol.attributes || []) {
        code += `    ${a.visibility || '+'}${a.attr_type || 'any'} ${a.name}\n`;
      }
      for (const m of symbol.methods || []) {
        code += `    ${m.visibility || '+'}${m.name}(${m.args || ''}) ${m.returns || ''}\n`;
      }
    }
    code += `  }\n`;
    for (const e of incomingEdges.slice(0, 12)) {
      const s = (nodeMap.get(e.source)?.name || e.source).replace(/[^A-Za-z0-9_]/g, '_');
      code += `  ${s} --> ${centerName} : ${e.relation || 'calls'}\n`;
    }
    for (const e of outgoingEdges.slice(0, 12)) {
      const t = (nodeMap.get(e.target)?.name || e.target).replace(/[^A-Za-z0-9_]/g, '_');
      code += `  ${centerName} --> ${t} : ${e.relation || 'calls'}\n`;
    }
    navigator.clipboard?.writeText(code);
    mermaidCopied = true;
    setTimeout(() => (mermaidCopied = false), 1500);
  }

  // CVE tab scope, language & quick-search filters
  let cveScope = $state<'target' | 'project'>('target');
  let cveQuery = $state('');
  let cveLangFilter = $state<'ALL' | 'Rust' | 'Solidity' | 'TS/JS' | 'Python' | 'C#' | 'Zig'>('ALL');

  function detectCveLang(a: CveAnomalyRecord): 'Rust' | 'Solidity' | 'TS/JS' | 'Python' | 'C#' | 'Zig' | 'Autre' {
    const fp = (a.file_path || '').toLowerCase();
    const id = (a.rule_id || a.cve_id || '').toUpperCase();
    if (fp.endsWith('.sol') || id.includes('SOL') || id.includes('DEFI')) return 'Solidity';
    if (fp.endsWith('.rs') || id.includes('RUST')) return 'Rust';
    if (fp.endsWith('.ts') || fp.endsWith('.tsx') || fp.endsWith('.js') || fp.endsWith('.svelte')) return 'TS/JS';
    if (fp.endsWith('.py') || id.includes('PY')) return 'Python';
    if (fp.endsWith('.cs') || id.includes('CSHARP') || id.includes('DOTNET')) return 'C#';
    if (fp.endsWith('.zig') || id.includes('ZIG')) return 'Zig';
    return 'Autre';
  }

  const displayedCves = $derived.by(() => {
    const base = cveScope === 'target' && activeAnomalies.length > 0 ? activeAnomalies : cockpitState.allViolations;
    const q = cveQuery.trim().toLowerCase();
    return base
      .filter((a) => {
        if (cveLangFilter !== 'ALL' && detectCveLang(a) !== cveLangFilter) return false;
        if (!q) return true;
        return (
          (a.cve_id || '').toLowerCase().includes(q) ||
          (a.rule_id || '').toLowerCase().includes(q) ||
          (a.title || '').toLowerCase().includes(q) ||
          (a.description || a.message || '').toLowerCase().includes(q) ||
          (a.file_path || '').toLowerCase().includes(q)
        );
      })
      .slice(0, 120);
  });

  async function ignoreCve(a: CveAnomalyRecord) {
    const key = a.rule_id || a.cve_id;
    if (!key) return;
    cockpitState.ignoreCweRule(key);
    try {
      await api.saveSettings({
        exclusions: cockpitState.settings.exclusions,
        active_cve_rules: cockpitState.settings.activeCveRules,
        ignored_cwes: cockpitState.settings.ignoredCwes,
      });
    } catch {
      // keep local ignore even if offline
    }
  }

  // Tasks live sync
  let tasksLoading = $state(false);
  let tasksError = $state('');

  async function refreshTasks() {
    tasksLoading = true;
    tasksError = '';
    try {
      const list = await api.getTasks();
      cockpitState.tasks = Array.isArray(list) ? list : [];
    } catch (e: any) {
      tasksError = String(e?.message || e || 'Erreur /api/tasks');
    } finally {
      tasksLoading = false;
    }
  }

  function formatTaskKindIcon(kind: string) {
    switch (kind) {
      case 'security_fix':
      case 'security':
        return '🛡️';
      case 'arch_refactor':
      case 'refactor':
        return '⚙️';
      case 'function':
        return '⚡';
      case 'research':
      case 'audit':
        return '🔍';
      case 'documentation':
        return '📖';
      case 'test':
        return '🧪';
      default:
        return '📌';
    }
  }

  async function setTaskStatus(task: TaskItem, status: 'pending' | 'in_progress' | 'done') {
    const progress = status === 'done' ? 100 : status === 'in_progress' ? 50 : 0;
    try {
      const readme = task.full_readme || task.readme || task.readme_summary || '';
      await api.updateTask(task.id, status, progress, `Statut mis à jour : ${status}`, readme, {
        agent_id: task.agent_id,
        agent_name: task.agent_name,
        color: task.color,
        title: task.title,
        target_symbol: task.target_symbol,
        target_file: task.target_file,
        priority: task.priority,
      });
      await refreshTasks();
    } catch (e) {
      console.error('Task update failed', e);
    }
  }

  $effect(() => {
    if (cockpitState.isInspectorOpen && cockpitState.activeTab === 'tasks') {
      refreshTasks();
    }
  });

  function jumpToSymbol(id: string) {
    cockpitState.selectSymbol(id, true);
  }

  function truncateSvg(str: string, max = 12): string {
    return str.length > max ? str.slice(0, max - 1) + '…' : str;
  }

  function formatRelColor(rel?: string): string {
    const r = normalizeEdgeRelation(rel);
    if (r === 'warns') return 'bg-orange-500/20 text-orange-300 border-orange-500/40';
    if (r === 'violates') return 'bg-rose-500/20 text-rose-300 border-rose-500/40';
    if (r === 'queries') return 'bg-purple-500/20 text-purple-300 border-purple-500/40';
    if (r === 'imports' || r === 'contains') return 'bg-amber-500/20 text-amber-300 border-amber-500/40';
    if (r === 'realtime' || r === 'documents') return 'bg-emerald-500/20 text-emerald-300 border-emerald-500/40';
    return 'bg-sky-500/15 text-sky-300 border-sky-500/35';
  }
</script>

{#if cockpitState.isInspectorOpen}
  <aside
    style="width: {drawerWidth}px;"
    class="absolute top-0 right-0 bottom-7 w-full sm:w-[396px] max-w-full sm:max-w-[92vw] bg-[#0b0e17]/95 backdrop-blur-xl border-l border-white/10 flex flex-col z-40 select-none shadow-[-16px_0_48px_rgba(0,0,0,0.6)] transition-[width] duration-75"
  >
    <!-- Left Border Drag Resizer Handle -->
    <div
      role="separator"
      tabindex="-1"
      aria-orientation="vertical"
      aria-valuenow={drawerWidth}
      onpointerdown={startInspectorResize}
      ondblclick={() => (drawerWidth = 396)}
      class="absolute left-0 top-0 bottom-0 w-1.5 hover:w-2 -ml-1 z-50 cursor-col-resize hover:bg-sky-500/60 active:bg-sky-400 transition-colors select-none shrink-0 {isResizing ? 'bg-sky-500 w-2' : ''}"
      title="Glisser pour ajuster la largeur de l'inspecteur (double-clic pour 396px)"
    ></div>
    <!-- Drawer Header -->
    <div class="px-3.5 py-2.5 border-b border-white/10 bg-[#0f172a]/70 flex items-start justify-between gap-2">
      <div class="min-w-0 flex-1">
        {#if symbol}
          <div class="flex items-center gap-1.5 flex-wrap">
            <span class="px-1.5 py-0.5 text-[10px] font-mono rounded bg-sky-500/15 text-sky-300 border border-sky-500/30">
              {symbol.stereotype || `«${symbol.kind}»`}
            </span>
            <button
              type="button"
              onclick={() => cockpitState.selectFolder(symbol.folder || symbol.cluster_id || 'root')}
              class="px-1.5 py-0.5 text-[10px] font-mono rounded bg-amber-500/10 hover:bg-amber-500/20 text-amber-300 border border-amber-500/30 cursor-pointer flex items-center gap-1"
              title="Inspecter tout le dossier"
            >
              <FolderOpen class="w-2.5 h-2.5" />
              {symbol.folder || symbol.cluster_id || 'root'}
            </button>
            {#if hasSecurityAlert}
              <span class="px-1.5 py-0.5 text-[10px] font-mono font-bold rounded bg-rose-500/25 text-rose-200 border border-rose-500/50 animate-pulse">
                🚨 {securityAnomalies.length || 1} CWE
              </span>
            {:else if hasLinesAlert}
              <span class="px-1.5 py-0.5 text-[10px] font-mono font-bold rounded bg-orange-500/25 text-orange-200 border border-orange-500/50">
                ⚠️ {symbol.loc || 0}/{symbol.metadata?.max_lines_limit || 300} L
              </span>
            {/if}
          </div>
          <h2 class="text-sm font-bold text-white truncate mt-1" title={symbol.name}>{symbol.name}</h2>
          <p class="text-[10px] font-mono text-slate-400 truncate" title={symbol.file_path}>
            {symbol.file_path}{symbol.line_number ? `:${symbol.line_number}` : ''}
          </p>
        {:else if isFolderMode}
          <div class="flex items-center gap-1.5">
            <span class="px-1.5 py-0.5 text-[10px] font-mono rounded bg-amber-500/15 text-amber-300 border border-amber-500/30">
              «Module / Dossier»
            </span>
            <span class="text-[10px] font-mono text-slate-400">{folderNodes.length} entités</span>
          </div>
          <h2 class="text-sm font-bold text-white truncate mt-1">📁 {selectedFolder}</h2>
          <p class="text-[10px] font-mono text-slate-400 truncate">
            {folderFiles.length} fichiers • {folderClasses.length} classes • {folderTotalLoc} LOC
          </p>
        {:else}
          <div class="text-xs font-semibold text-slate-300">Inspecteur Spatial</div>
          <p class="text-[11px] text-slate-400">Cliquez une bulle ou un dossier du graphe.</p>
        {/if}
      </div>

      <div class="flex items-center gap-1 shrink-0">
        {#if symbol}
          <button
            type="button"
            onclick={() => (cockpitState.visionMode = cockpitState.visionMode === 'xray' ? 'standard' : 'xray')}
            title="Activer / Couper le Tunnel X-Ray sur ce nœud"
            class="p-1.5 rounded border cursor-pointer {cockpitState.visionMode === 'xray' ? 'bg-purple-500/25 border-purple-500/50 text-purple-200' : 'bg-white/5 hover:bg-purple-500/20 text-slate-300 border-white/10'}"
          >
            <Radio class="w-3.5 h-3.5" />
          </button>
          <button
            type="button"
            onclick={() => cockpitState.requestFocusSymbol(symbol.id)}
            title="Centrer la caméra sur ce symbole"
            class="p-1.5 rounded bg-white/5 hover:bg-sky-500/20 text-slate-300 hover:text-sky-300 border border-white/10 cursor-pointer"
          >
            <Crosshair class="w-3.5 h-3.5" />
          </button>
        {/if}
        <button
          type="button"
          onclick={() => (drawerWidth = drawerWidth >= 550 ? 396 : 600)}
          title={drawerWidth >= 550 ? "Réduire la largeur de l'inspecteur" : "Agrandir la largeur de l'inspecteur"}
          class="p-1.5 rounded bg-white/5 hover:bg-white/10 text-slate-300 hover:text-white border border-white/10 cursor-pointer"
        >
          {#if drawerWidth >= 550}<Minimize2 class="w-3.5 h-3.5" />{:else}<Maximize2 class="w-3.5 h-3.5" />{/if}
        </button>
        <button
          type="button"
          onclick={() => (cockpitState.isInspectorOpen = false)}
          aria-label="Fermer l'inspecteur"
          class="p-1.5 rounded bg-white/5 hover:bg-white/10 text-slate-400 hover:text-white border border-white/10 cursor-pointer"
        >
          <X class="w-3.5 h-3.5" />
        </button>
      </div>
    </div>

    <!-- Quick Action Strip -->
    {#if symbol || isFolderMode}
      <div class="px-3 py-1.5 border-b border-white/5 bg-black/25 flex items-center gap-1.5 text-[11px]">
        {#if symbol && symbol.file_path}
          <button
            type="button"
            onclick={() => cockpitState.openInIde(symbol.file_path, symbol.line_number)}
            class="flex-1 flex items-center justify-center gap-1.5 py-1 px-2 rounded bg-indigo-500/20 hover:bg-indigo-500/35 border border-indigo-500/40 text-indigo-300 font-medium cursor-pointer transition-colors shadow-xs"
            title="Ouvrir directement dans l'IDE à la fonction (Alt+2)"
          >
            <Code2 class="w-3.5 h-3.5 text-indigo-400" />
            <span>Ouvrir dans l'IDE</span>
          </button>
        {/if}
        <button
          type="button"
          onclick={() => cockpitState.openDoc(symbol ? 'symbol' : 'folder')}
          class="flex-1 flex items-center justify-center gap-1.5 py-1 px-2 rounded bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-500/35 text-emerald-300 font-medium cursor-pointer transition-colors"
        >
          <BookOpen class="w-3.5 h-3.5" />
          <span>Doc / Source</span>
        </button>
        {#if symbol}
          <button
            type="button"
            onclick={() => cockpitState.openPromptModal('context')}
            class="flex-1 flex items-center justify-center gap-1.5 py-1 px-2 rounded bg-purple-500/15 hover:bg-purple-500/25 border border-purple-500/35 text-purple-300 font-medium cursor-pointer transition-colors"
          >
            <Sparkles class="w-3.5 h-3.5" />
            <span>Prompt IA</span>
          </button>
        {/if}
      </div>
    {/if}

    <!-- Tabs -->
    <div class="flex border-b border-white/10 bg-[#0d111a] text-[11px] font-medium px-1">
      <button
        type="button"
        onclick={() => (cockpitState.activeTab = 'debrief')}
        class="flex-1 py-2 px-1 border-b-2 transition-colors cursor-pointer {cockpitState.activeTab === 'debrief' ? 'border-sky-400 text-sky-300' : 'border-transparent text-slate-400 hover:text-slate-200'}"
      >
        Débrief
      </button>
      <button
        type="button"
        onclick={() => (cockpitState.activeTab = 'uml')}
        class="flex-1 py-2 px-1 border-b-2 transition-colors cursor-pointer {cockpitState.activeTab === 'uml' ? 'border-indigo-400 text-indigo-300' : 'border-transparent text-slate-400 hover:text-slate-200'}"
      >
        UML
      </button>
      <button
        type="button"
        onclick={() => (cockpitState.activeTab = 'relations')}
        class="flex-1 py-2 px-1 border-b-2 transition-colors cursor-pointer {cockpitState.activeTab === 'relations' ? 'border-cyan-400 text-cyan-300' : 'border-transparent text-slate-400 hover:text-slate-200'}"
      >
        Flux ({incomingEdges.length + outgoingEdges.length})
      </button>
      <button
        type="button"
        onclick={() => (cockpitState.activeTab = 'cve')}
        class="flex-1 py-2 px-1 border-b-2 transition-colors cursor-pointer {cockpitState.activeTab === 'cve' ? 'border-rose-400 text-rose-300' : 'border-transparent text-slate-400 hover:text-slate-200'}"
      >
        CVE ({activeAnomalies.length || cockpitState.allViolations.length})
      </button>
      <button
        type="button"
        onclick={() => (cockpitState.activeTab = 'tasks')}
        class="flex-1 py-2 px-1 border-b-2 transition-colors cursor-pointer {cockpitState.activeTab === 'tasks' ? 'border-emerald-400 text-emerald-300' : 'border-transparent text-slate-400 hover:text-slate-200'}"
      >
        Tâches
      </button>
    </div>

    <!-- Tab Body -->
    <div class="flex-1 overflow-y-auto p-3.5 space-y-3 text-xs select-text">
      {#if cockpitState.activeTab === 'debrief'}
        {#if symbol}
          <!-- Immediate CWE Security Alert Box when clicking a blinking/vulnerable file or function -->
          {#if hasSecurityAlert}
            <div class="p-2.5 rounded-xl bg-rose-950/60 border border-rose-500/60 space-y-2 shadow-lg">
              <div class="flex items-center justify-between gap-2">
                <span class="text-[11px] font-extrabold text-rose-200 flex items-center gap-1.5">
                  <ShieldAlert class="w-4 h-4 text-rose-400" />
                  🚨 ALERTE CWE & SAST ({securityAnomalies.length || 1})
                </span>
                <button
                  type="button"
                  onclick={() => (cockpitState.activeTab = 'cve')}
                  class="px-1.5 py-0.5 rounded bg-rose-500/25 hover:bg-rose-500/40 text-rose-100 text-[9.5px] font-mono cursor-pointer"
                >
                  Détails ➔
                </button>
              </div>
              {#if securityAnomalies.length === 0}
                <div class="p-2 rounded-lg bg-black/45 border border-rose-500/35 space-y-1">
                  <div class="text-[11px] text-rose-100">Violation SAST / CWE détectée dans ce fichier ou l'un de ses symboles.</div>
                  <div class="pt-0.5 flex gap-1.5">
                    <button
                      type="button"
                      onclick={() => (cockpitState.isBountyModalOpen = true)}
                      class="flex items-center gap-1 px-2 py-0.5 rounded bg-amber-500/20 hover:bg-amber-500/30 border border-amber-500/40 text-amber-200 text-[10px] font-semibold cursor-pointer"
                    >
                      <Bug class="w-3 h-3" /> 🧪 PoC Bug Bounty
                    </button>
                  </div>
                </div>
              {/if}
              {#each securityAnomalies.slice(0, 3) as alert}
                <div class="p-2 rounded-lg bg-black/45 border border-rose-500/35 space-y-1">
                  <div class="flex items-center justify-between gap-1.5">
                    <span class="px-1.5 py-0.5 rounded bg-rose-500/30 text-rose-200 font-mono text-[10px] font-bold">
                      {alert.cve_id || alert.rule_id}
                    </span>
                    <span class="text-[9.5px] font-mono text-rose-300">{alert.severity} • L{alert.line_number}</span>
                  </div>
                  <p class="text-[11px] text-slate-200 leading-snug">{alert.description || alert.message}</p>
                  {#if alert.transmitted_data}
                    <div class="text-[10px] font-mono text-amber-300 bg-amber-500/10 px-1.5 py-0.5 rounded">
                      📦 Vecteur : {alert.transmitted_data}
                    </div>
                  {/if}
                  <div class="pt-0.5 flex gap-1.5">
                    <button
                      type="button"
                      onclick={() => (cockpitState.isBountyModalOpen = true)}
                      class="flex items-center gap-1 px-2 py-0.5 rounded bg-amber-500/20 hover:bg-amber-500/30 border border-amber-500/40 text-amber-200 text-[10px] font-semibold cursor-pointer"
                    >
                      <Bug class="w-3 h-3" /> 🧪 PoC Bug Bounty
                    </button>
                  </div>
                </div>
              {/each}
            </div>
          {/if}

          <!-- Amber Exceeded Lines Warning Box (Contrat Architectural) -->
          {#if hasLinesAlert}
            <div class="p-2.5 rounded-xl bg-amber-950/60 border border-amber-500/60 space-y-1.5 shadow-lg">
              <div class="flex items-center justify-between gap-2">
                <span class="text-[11px] font-extrabold text-amber-200 flex items-center gap-1.5">
                  <ShieldAlert class="w-4 h-4 text-amber-400" />
                  ⚠️ DÉPASSEMENT CONTRAT LIGNES ({symbol.loc || 0} / {effectiveContractMaxLines} L)
                </span>
                <span class="px-1.5 py-0.5 rounded bg-amber-500/25 text-amber-200 font-mono text-[9.5px] font-bold">
                  CONTRAT ARCHITECTURAL
                </span>
              </div>
              <p class="text-[11px] text-amber-100/90 leading-snug">
                Ce fichier dépasse la limite contractuelle de lignes ({effectiveContractMaxLines} lignes). C'est un avertissement de budget d'architecture et non une alerte CWE. Ajustez le seuil du contrat ou découpez le fichier.
              </p>
            </div>
          {/if}

          <!-- Layer & BLAKE3 seals -->
          <div class="flex flex-wrap gap-1.5 items-center">
            <span class="px-2 py-0.5 rounded-full text-[10px] font-mono bg-white/5 border border-white/10 text-slate-300">
              Couche: {symbol.layer}
            </span>
            {#if symbol.metadata?.blake3_hash}
              <span class="px-2 py-0.5 rounded-full text-[10px] font-mono flex items-center gap-1 {symbol.metadata.lock_verified ? 'bg-emerald-500/15 border border-emerald-500/40 text-emerald-300' : 'bg-amber-500/15 border border-amber-500/40 text-amber-300'}">
                <Lock class="w-2.5 h-2.5" />
                BLAKE3 {symbol.metadata.lock_verified ? 'Scellé' : 'Modifié'} ({symbol.metadata.ears_count || 0} EARS)
              </span>
            {/if}
            {#if symbol.metadata?.file_blake3_hash}
              <span class="px-2 py-0.5 rounded-full text-[10px] font-mono bg-sky-500/10 border border-sky-500/30 text-sky-300" title="Empreinte BLAKE3 du fichier source">
                # {symbol.metadata.file_blake3_hash.slice(0, 10)}
              </span>
            {/if}
          </div>

          <!-- Contrat Modifiable BLAKE3 (Fichier & Dossier) -->
          <div class="p-2.5 rounded-xl bg-slate-900/90 border {hasLinesAlert ? 'border-orange-500/50' : 'border-emerald-500/30'} space-y-2">
            <div class="flex items-center justify-between gap-2">
              <div class="text-[10.5px] font-mono font-bold text-emerald-300 flex items-center gap-1.5">
                <Lock class="w-3.5 h-3.5 text-emerald-400" />
                <span>CONTRAT BLAKE3 ({symbol.metadata?.contract_folder || symbol.folder || 'root'})</span>
              </div>
              {#if symbol.metadata?.file_max_lines_override}
                <span class="px-1.5 py-0.5 rounded bg-orange-500/20 border border-orange-500/40 text-orange-200 font-mono text-[9px]">
                  Override fichier actif
                </span>
              {/if}
            </div>
            <div class="flex items-center gap-2">
              <label class="text-[10px] font-mono text-slate-300 shrink-0" for="inspector-max-lines-file">
                Max lignes :
              </label>
              <input
                id="inspector-max-lines-file"
                type="number"
                min="10"
                max="50000"
                step="50"
                bind:value={contractMaxLinesInput}
                class="w-24 px-2 py-1 rounded bg-black/60 border border-white/15 text-white font-mono text-xs focus:border-emerald-400 focus:outline-none"
              />
              <div class="flex items-center gap-1 flex-wrap">
                {#each [200, 300, 500, 800, 1500] as preset}
                  <button
                    type="button"
                    onclick={() => (contractMaxLinesInput = preset)}
                    class="px-1.5 py-0.5 rounded text-[9.5px] font-mono border cursor-pointer {contractMaxLinesInput === preset ? 'bg-emerald-500/25 border-emerald-500/50 text-emerald-200' : 'bg-white/5 border-white/10 text-slate-400 hover:text-white'}"
                  >
                    {preset}
                  </button>
                {/each}
              </div>
            </div>
            <div class="flex flex-wrap gap-1.5 pt-0.5">
              <button
                type="button"
                disabled={contractSaving}
                onclick={() => saveContractBudget('file')}
                class="flex-1 py-1 px-2 rounded bg-orange-500/20 hover:bg-orange-500/30 border border-orange-500/45 text-orange-200 font-mono text-[10px] font-semibold cursor-pointer disabled:opacity-50"
                title="Appliquer cette limite uniquement à ce fichier et sceller BLAKE3"
              >
                📄 Sceller Fichier
              </button>
              <button
                type="button"
                disabled={contractSaving}
                onclick={() => saveContractBudget('folder')}
                class="flex-1 py-1 px-2 rounded bg-emerald-500/20 hover:bg-emerald-500/30 border border-emerald-500/45 text-emerald-200 font-mono text-[10px] font-semibold cursor-pointer disabled:opacity-50"
                title="Appliquer cette limite par défaut à tout le dossier et sceller BLAKE3"
              >
                📁 Sceller Dossier
              </button>
              {#if symbol.metadata?.file_max_lines_override}
                <button
                  type="button"
                  disabled={contractSaving}
                  onclick={() => saveContractBudget('clear_file')}
                  class="py-1 px-2 rounded bg-white/5 hover:bg-white/15 border border-white/15 text-slate-300 font-mono text-[10px] cursor-pointer disabled:opacity-50"
                  title="Supprimer l'override spécifique du fichier et hériter du dossier"
                >
                  ↺ Hériter
                </button>
              {/if}
            </div>
            {#if contractSaveStatus}
              <div class="text-[10px] font-mono text-emerald-300">{contractSaveStatus}</div>
            {/if}
          </div>

          <!-- KPI grid -->
          <div class="grid grid-cols-2 gap-2">
            <div class="p-2.5 rounded-lg bg-white/[0.03] border {hasLinesAlert ? 'border-orange-500/50 bg-orange-500/5' : 'border-white/10'}">
              <div class="text-[10px] text-slate-400 uppercase font-mono">Lignes (LOC / Max)</div>
              <div class="text-base font-bold font-mono {hasLinesAlert ? 'text-orange-400' : 'text-white'}">
                {symbol.loc || 1} <span class="text-xs font-normal text-slate-400">/ {effectiveContractMaxLines}</span>
              </div>
            </div>
            <div class="p-2.5 rounded-lg bg-white/[0.03] border border-white/10">
              <div class="text-[10px] text-slate-400 uppercase font-mono">Complexité McCabe</div>
              <div class="text-base font-bold font-mono {(symbol.cyclomatic_complexity || 1) >= 10 ? 'text-amber-400' : 'text-sky-300'}">
                {symbol.cyclomatic_complexity || 1}
              </div>
            </div>
            <div class="p-2.5 rounded-lg bg-white/[0.03] border border-white/10">
              <div class="text-[10px] text-slate-400 uppercase font-mono">Appels Entrants</div>
              <div class="text-base font-bold text-cyan-300 font-mono">{incomingEdges.length || symbol.in_degree}</div>
            </div>
            <div class="p-2.5 rounded-lg bg-white/[0.03] border border-white/10">
              <div class="text-[10px] text-slate-400 uppercase font-mono">Appels Sortants</div>
              <div class="text-base font-bold text-purple-300 font-mono">{outgoingEdges.length || symbol.out_degree}</div>
            </div>
          </div>

          <!-- Visual Endpoint I/O & Access Documentation Card -->
          {#if symbol.metadata?.endpoint}
            {@const ep = symbol.metadata.endpoint}
            {@const lvl = String(symbol.metadata.access_level || ep.access_level || 'public').toLowerCase()}
            <div class="p-3 rounded-xl bg-gradient-to-br from-slate-900/95 via-[#0b1222]/95 to-slate-950/95 border {lvl === 'admin' ? 'border-rose-500/50' : lvl === 'player' ? 'border-cyan-500/50' : 'border-emerald-500/50'} space-y-2.5 shadow-lg">
              <div class="flex items-center justify-between gap-2">
                <div class="text-[10px] font-mono uppercase tracking-wider text-slate-300 font-bold">
                  📡 Contrat Visuel Endpoint & I/O
                </div>
                {#if lvl === 'admin'}
                  <span class="px-2 py-0.5 rounded-full text-[9.5px] font-mono font-bold bg-rose-500/20 text-rose-300 border border-rose-500/50">
                    🔒 ADMIN ONLY
                  </span>
                {:else if lvl === 'player'}
                  <span class="px-2 py-0.5 rounded-full text-[9.5px] font-mono font-bold bg-cyan-500/20 text-cyan-300 border border-cyan-500/50">
                    🎮 JOUEUR (JWT)
                  </span>
                {:else}
                  <span class="px-2 py-0.5 rounded-full text-[9.5px] font-mono font-bold bg-emerald-500/20 text-emerald-300 border border-emerald-500/50">
                    🌐 PUBLIC
                  </span>
                {/if}
              </div>

              <!-- Method + Mounted Route -->
              <div class="flex items-center gap-2 px-2.5 py-1.5 rounded-lg bg-black/55 border border-white/10 font-mono text-[11px]">
                <span class="px-1.5 py-0.5 rounded text-[9.5px] font-bold {ep.method === 'DELETE' ? 'bg-rose-500/25 text-rose-300' : ep.method === 'POST' || ep.method === 'PATCH' || ep.method === 'PUT' ? 'bg-amber-500/25 text-amber-300' : ep.method === 'WS' ? 'bg-purple-500/25 text-purple-300' : 'bg-emerald-500/25 text-emerald-300'}">
                  {ep.method || 'HTTP'}
                </span>
                <span class="text-white font-semibold truncate">{ep.path || symbol.name}</span>
              </div>

              <!-- Middlewares Pipeline -->
              {#if ep.middlewares && ep.middlewares.length > 0}
                <div class="space-y-1">
                  <div class="text-[9.5px] font-mono uppercase text-slate-400">🛡️ Pipeline Middlewares</div>
                  <div class="flex flex-wrap items-center gap-1">
                    {#each ep.middlewares as mw, idx}
                      <span class="px-1.5 py-0.5 rounded text-[9.5px] font-mono border {mw.toLowerCase().includes('admin') ? 'bg-rose-500/15 text-rose-300 border-rose-500/40' : mw.toLowerCase().includes('auth') || mw.toLowerCase().includes('csrf') ? 'bg-cyan-500/15 text-cyan-200 border-cyan-500/40' : 'bg-white/5 text-slate-300 border-white/10'}">
                        {mw}
                      </span>
                      {#if idx < ep.middlewares.length - 1}
                        <span class="text-slate-500 text-[9px]">→</span>
                      {/if}
                    {/each}
                  </div>
                </div>
              {/if}

              <!-- Inputs (Zod / Path / File / Socket) -->
              <div class="space-y-1">
                <div class="flex items-center justify-between text-[9.5px] font-mono uppercase text-emerald-300">
                  <span>📥 Données d'Entrée ({ep.inputs?.length || 0})</span>
                  {#if ep.validator}
                    <span class="text-[9px] text-emerald-400/80 normal-case">Zod: {ep.validator}</span>
                  {/if}
                </div>
                {#if ep.inputs && ep.inputs.length > 0}
                  <div class="rounded-lg bg-black/45 border border-emerald-500/25 divide-y divide-white/5 max-h-44 overflow-y-auto">
                    {#each ep.inputs as inp}
                      <div class="px-2 py-1.5 flex items-center justify-between gap-2 text-[10px] font-mono">
                        <div class="flex items-center gap-1.5 min-w-0">
                          <span class="px-1 py-0.2 rounded bg-white/5 text-[8.5px] text-slate-400 uppercase">{inp.source || 'body'}</span>
                          <span class="text-emerald-200 font-semibold truncate">{inp.name}</span>
                          {#if inp.required}
                            <span class="text-rose-400 text-[9px]" title="Champ requis">*</span>
                          {/if}
                        </div>
                        <span class="text-sky-300 text-[9.5px] shrink-0">{inp.field_type || 'any'}</span>
                      </div>
                    {/each}
                  </div>
                {:else}
                  <div class="px-2 py-1 rounded bg-black/30 text-[10px] font-mono text-slate-500 italic">
                    Aucun paramètre de body requis (requête GET / contexte JWT).
                  </div>
                {/if}
              </div>

              <!-- Function / Handler Description -->
              {#if ep.handler || ep.summary || symbol.docstring}
                <div class="space-y-1">
                  <div class="text-[9.5px] font-mono uppercase text-indigo-300">⚙️ Fonction & Handler</div>
                  <div class="p-2 rounded-lg bg-black/40 border border-indigo-500/25 space-y-1">
                    {#if ep.handler}
                      <div class="font-mono text-[10px] text-indigo-200">Handler : <span class="text-white font-semibold">{ep.handler}</span></div>
                    {/if}
                    {#if ep.summary || symbol.docstring}
                      <p class="text-[10.5px] text-slate-200 leading-relaxed whitespace-pre-wrap">{ep.summary || symbol.docstring}</p>
                    {/if}
                  </div>
                </div>
              {/if}

              <!-- Outputs -->
              {#if ep.outputs && ep.outputs.length > 0}
                <div class="space-y-1">
                  <div class="text-[9.5px] font-mono uppercase text-sky-300">📤 Données de Sortie ({ep.outputs.length})</div>
                  <div class="flex flex-wrap gap-1">
                    {#each ep.outputs as out}
                      <span class="px-2 py-0.5 rounded bg-sky-500/12 border border-sky-500/35 font-mono text-[9.5px] text-sky-200">
                        {out}
                      </span>
                    {/each}
                  </div>
                </div>
              {/if}
            </div>
          {/if}

          <!-- Function / Class Declaration & Signature + Docstring -->
          {#if fullDeclaration || symbol.docstring || lazyAstComment}
            <div class="p-2.5 rounded-lg bg-slate-900/85 border border-sky-500/30 space-y-2">
              <div class="text-[10px] font-mono uppercase text-sky-400">⚡ Déclaration & Contrat AST</div>
              {#if fullDeclaration}
                <pre class="p-2 rounded bg-black/55 border border-white/10 font-mono text-[10.5px] text-sky-200 overflow-x-auto whitespace-pre-wrap break-all">{fullDeclaration}</pre>
              {/if}
              {#if symbol.docstring || lazyAstComment}
                <p class="text-[11px] text-slate-200 border-l-2 border-emerald-400/60 pl-2 whitespace-pre-wrap leading-relaxed">
                  {symbol.docstring || lazyAstComment}
                </p>
              {/if}
              {#if symbol.methods?.[0]?.calls && symbol.methods[0].calls.length > 0}
                <div class="flex flex-wrap gap-1 pt-0.5">
                  <span class="text-[9.5px] font-mono text-slate-400">Appels internes :</span>
                  {#each symbol.methods[0].calls.slice(0, 12) as c}
                    <span class="px-1.5 py-0.5 rounded bg-white/5 border border-white/10 font-mono text-[9.5px] text-cyan-300">{c}</span>
                  {/each}
                </div>
              {/if}
            </div>
          {/if}

          <!-- Inline Callers & Callees right in Débrief for fast inspection -->
          {#if !symbol.is_file && (incomingEdges.length > 0 || outgoingEdges.length > 0)}
            <div class="space-y-2">
              {#if incomingEdges.length > 0}
                <div>
                  <div class="text-[10px] font-mono uppercase text-purple-300 mb-1">📥 Appelants ({incomingEdges.length})</div>
                  <div class="space-y-1 max-h-28 overflow-y-auto pr-1">
                    {#each incomingEdges.slice(0, 8) as e}
                      {@const src = nodeMap.get(e.source)}
                      <button
                        type="button"
                        onclick={() => jumpToSymbol(e.source)}
                        class="w-full flex items-center justify-between px-2 py-1 rounded bg-white/[0.03] hover:bg-purple-500/15 border border-white/5 text-left cursor-pointer"
                      >
                        <span class="font-mono text-[10.5px] text-slate-200 truncate">{src?.name || e.source}</span>
                        <span class="text-[9.5px] text-purple-300 shrink-0 ml-2">{e.relation || 'calls'}</span>
                      </button>
                    {/each}
                  </div>
                </div>
              {/if}
              {#if outgoingEdges.length > 0}
                <div>
                  <div class="text-[10px] font-mono uppercase text-sky-300 mb-1">📤 Sous-Appels ({outgoingEdges.length})</div>
                  <div class="space-y-1 max-h-28 overflow-y-auto pr-1">
                    {#each outgoingEdges.slice(0, 8) as e}
                      {@const tgt = nodeMap.get(e.target)}
                      <button
                        type="button"
                        onclick={() => jumpToSymbol(e.target)}
                        class="w-full flex items-center justify-between px-2 py-1 rounded bg-white/[0.03] hover:bg-sky-500/15 border border-white/5 text-left cursor-pointer"
                      >
                        <span class="font-mono text-[10.5px] text-slate-200 truncate">{tgt?.name || e.target}</span>
                        <span class="text-[9.5px] text-sky-300 shrink-0 ml-2">{e.relation || 'calls'}</span>
                      </button>
                    {/each}
                  </div>
                </div>
              {/if}
            </div>
          {/if}

          {#if siblingSymbols.length > 0}
            <div>
              <div class="text-[10px] font-mono uppercase text-slate-400 mb-1.5">
                Symboles contenus / frères dans ce fichier ({siblingSymbols.length})
              </div>
              <div class="space-y-1 max-h-44 overflow-y-auto pr-1">
                {#each siblingSymbols as sub}
                  <button
                    type="button"
                    onclick={() => jumpToSymbol(sub.id)}
                    class="w-full flex items-center justify-between px-2.5 py-1.5 rounded bg-white/[0.03] hover:bg-sky-500/15 border border-white/5 hover:border-sky-500/35 text-left cursor-pointer transition-colors"
                  >
                    <span class="truncate font-mono text-[11px] text-slate-200">
                      {sub.has_security_violation ? '🚨' : sub.is_class ? '🏛️' : '⚡'} {sub.name}
                    </span>
                    <span class="text-[10px] text-sky-400 shrink-0 ml-2">{sub.stereotype || sub.kind}</span>
                  </button>
                {/each}
              </div>
            </div>
          {/if}
        {:else if isFolderMode}
          {#if securityAnomalies.length > 0}
            <div class="p-2.5 rounded-xl bg-rose-950/60 border border-rose-500/50 space-y-1">
              <div class="text-[11px] font-bold text-rose-200">🚨 {securityAnomalies.length} Alerte(s) CWE dans ce dossier</div>
              <button
                type="button"
                onclick={() => (cockpitState.activeTab = 'cve')}
                class="text-[10.5px] text-rose-300 underline cursor-pointer"
              >
                Voir toutes les vulnérabilités ➔
              </button>
            </div>
          {/if}
          {#if linesAnomalies.length > 0}
            <div class="p-2.5 rounded-xl bg-orange-950/60 border border-orange-500/50 space-y-1">
              <div class="text-[11px] font-bold text-orange-200">
                ⚠️ {linesAnomalies.length} fichier(s) dépassent la limite de {effectiveContractMaxLines} lignes
              </div>
              <div class="text-[10px] text-orange-100/85">
                Ajustez le budget de lignes du dossier ci-dessous pour mettre à jour et sceller le contrat BLAKE3.
              </div>
            </div>
          {/if}

          <!-- Contrat Modifiable BLAKE3 du Dossier -->
          <div class="p-2.5 rounded-xl bg-slate-900/90 border {linesAnomalies.length > 0 ? 'border-orange-500/50' : 'border-emerald-500/30'} space-y-2">
            <div class="flex items-center justify-between gap-2">
              <div class="text-[10.5px] font-mono font-bold text-emerald-300 flex items-center gap-1.5">
                <Lock class="w-3.5 h-3.5 text-emerald-400" />
                <span>CONTRAT DU DOSSIER ({selectedFolder})</span>
              </div>
              {#if folderContractNode?.metadata?.blake3_hash}
                <span class="px-1.5 py-0.5 rounded bg-emerald-500/15 border border-emerald-500/35 text-emerald-300 font-mono text-[9px]">
                  #{folderContractNode.metadata.blake3_hash.slice(0, 8)}
                </span>
              {/if}
            </div>
            <div class="flex items-center gap-2">
              <label class="text-[10px] font-mono text-slate-300 shrink-0" for="inspector-max-lines-folder">
                Max lignes / fichier :
              </label>
              <input
                id="inspector-max-lines-folder"
                type="number"
                min="10"
                max="50000"
                step="50"
                bind:value={contractMaxLinesInput}
                class="w-24 px-2 py-1 rounded bg-black/60 border border-white/15 text-white font-mono text-xs focus:border-emerald-400 focus:outline-none"
              />
              <button
                type="button"
                disabled={contractSaving}
                onclick={() => saveContractBudget('folder')}
                class="flex-1 py-1 px-2 rounded bg-emerald-500/20 hover:bg-emerald-500/30 border border-emerald-500/45 text-emerald-200 font-mono text-[10px] font-semibold cursor-pointer disabled:opacity-50"
              >
                🔒 Sceller BLAKE3
              </button>
            </div>
            <div class="flex items-center gap-1 flex-wrap">
              {#each [200, 300, 500, 800, 1500] as preset}
                <button
                  type="button"
                  onclick={() => (contractMaxLinesInput = preset)}
                  class="px-1.5 py-0.5 rounded text-[9.5px] font-mono border cursor-pointer {contractMaxLinesInput === preset ? 'bg-emerald-500/25 border-emerald-500/50 text-emerald-200' : 'bg-white/5 border-white/10 text-slate-400 hover:text-white'}"
                >
                  {preset} L
                </button>
              {/each}
            </div>
            {#if contractSaveStatus}
              <div class="text-[10px] font-mono text-emerald-300">{contractSaveStatus}</div>
            {/if}
          </div>

          <div class="grid grid-cols-2 gap-2">
            <div class="p-2.5 rounded-lg bg-white/[0.03] border border-white/10">
              <div class="text-[10px] text-slate-400 uppercase font-mono">Fichiers</div>
              <div class="text-base font-bold text-white font-mono">{folderFiles.length}</div>
            </div>
            <div class="p-2.5 rounded-lg bg-white/[0.03] border border-white/10">
              <div class="text-[10px] text-slate-400 uppercase font-mono">Classes / Structs</div>
              <div class="text-base font-bold text-indigo-300 font-mono">{folderClasses.length}</div>
            </div>
            <div class="p-2.5 rounded-lg bg-white/[0.03] border border-white/10">
              <div class="text-[10px] text-slate-400 uppercase font-mono">LOC Cumulés</div>
              <div class="text-base font-bold text-sky-300 font-mono">{folderTotalLoc}</div>
            </div>
            <div class="p-2.5 rounded-lg bg-white/[0.03] border border-white/10">
              <div class="text-[10px] text-slate-400 uppercase font-mono">Alertes CWE / Lignes</div>
              <div class="text-base font-bold font-mono">
                <span class="text-rose-400">{securityAnomalies.length}</span>
                <span class="text-slate-500 text-xs"> / </span>
                <span class="text-orange-400">{linesAnomalies.length}</span>
              </div>
            </div>
          </div>

          <div>
            <div class="text-[10px] font-mono uppercase text-slate-400 mb-1.5">
              Contenu du dossier ({folderNodes.length})
            </div>
            <div class="space-y-1 max-h-72 overflow-y-auto pr-1">
              {#each folderNodes.slice(0, 45) as item}
                {@const itemKind = getNodeAlertKind(item)}
                <button
                  type="button"
                  onclick={() => jumpToSymbol(item.id)}
                  class="w-full flex items-center justify-between px-2.5 py-1.5 rounded bg-white/[0.03] hover:bg-sky-500/15 border border-white/5 hover:border-sky-500/35 text-left cursor-pointer"
                >
                  <span class="truncate font-mono text-[11px] {itemKind === 'security' ? 'text-rose-200' : itemKind === 'lines_exceeded' ? 'text-amber-300' : 'text-slate-200'}">
                    {itemKind === 'security' ? '🚨' : itemKind === 'lines_exceeded' ? '⚠️' : item.is_file ? '📄' : item.is_class ? '🏛️' : '⚡'} {item.name}
                  </span>
                  <span class="text-[10px] text-slate-400 shrink-0 ml-2">{item.loc || 0} L • {item.layer}</span>
                </button>
              {/each}
            </div>
          </div>
        {:else}
          <div class="py-12 text-center text-slate-400 space-y-2">
            <Layers class="w-8 h-8 text-sky-400/60 mx-auto" />
            <p class="font-medium text-slate-300">Aucune entité sélectionnée</p>
            <p class="text-[11px]">Cliquez sur une bulle lumineuse ou une membrane de dossier dans le graphe.</p>
          </div>
        {/if}

      {:else if cockpitState.activeTab === 'uml'}
        {#if symbol || isFolderMode}
          <!-- UML Structured Card + Mermaid Copy -->
          <div class="flex justify-end">
            <button
              type="button"
              onclick={copyMermaidDiagram}
              class="flex items-center gap-1 px-2.5 py-1 rounded-md bg-indigo-500/15 hover:bg-indigo-500/25 border border-indigo-500/35 text-indigo-300 text-[10px] font-semibold cursor-pointer"
            >
              {#if mermaidCopied}<Check class="w-3 h-3 text-emerald-400" /><span>Mermaid Copié</span>{:else}<Copy class="w-3 h-3" /><span>📋 Copier Mermaid UML</span>{/if}
            </button>
          </div>

          <div class="rounded-xl border border-indigo-500/35 bg-[#090d16] overflow-hidden shadow-lg">
            <div class="px-3.5 py-2.5 bg-indigo-950/50 border-b border-indigo-500/30 text-center">
              <div class="text-[10px] font-mono text-indigo-300">
                {symbol ? (symbol.stereotype || `«${symbol.kind}»`) : '«Module / Dossier»'}
              </div>
              <div class="text-sm font-bold text-white truncate">
                {symbol ? symbol.name : `📁 ${selectedFolder}`}
              </div>
              {#if symbol?.galaxy}
                <div class="text-[9.5px] font-mono text-slate-400 mt-0.5">
                  galaxy:{symbol.galaxy} • layer:{symbol.layer}
                </div>
              {/if}
            </div>

            <!-- Attributes / Properties Compartment -->
            <div class="px-3 py-2 border-b border-indigo-500/20 space-y-1 font-mono text-[11px]">
              <div class="text-[9px] uppercase tracking-wider text-slate-500 mb-1">Attributs & Signatures</div>
              {#if symbol?.attributes && symbol.attributes.length > 0}
                {#each symbol.attributes as attr}
                  <div class="flex items-center justify-between gap-2 text-slate-200">
                    <span class="truncate"><span class="text-emerald-400">{attr.visibility || '+'}</span> {attr.name}</span>
                    <span class="text-[10px] text-sky-300 shrink-0">: {attr.attr_type || attr.type || 'any'}</span>
                  </div>
                {/each}
              {:else if symbol}
                <div class="flex items-center justify-between text-slate-300">
                  <span><span class="text-emerald-400">+</span> file_path</span>
                  <span class="text-sky-300 truncate max-w-[190px]">: {symbol.file_path}</span>
                </div>
                <div class="flex items-center justify-between text-slate-300">
                  <span><span class="text-emerald-400">+</span> lines_count / complexity</span>
                  <span class="text-amber-300">: {symbol.loc || 1} LOC / CC {symbol.cyclomatic_complexity || 1}</span>
                </div>
              {:else}
                <div class="flex items-center justify-between text-slate-300">
                  <span><span class="text-emerald-400">+</span> fichiers / classes</span>
                  <span class="text-sky-300">: {folderFiles.length} / {folderClasses.length}</span>
                </div>
              {/if}
            </div>

            <!-- Methods / Operations Compartment -->
            <div class="px-3 py-2 space-y-1.5 font-mono text-[11px]">
              <div class="text-[9px] uppercase tracking-wider text-slate-500">
                {symbol ? 'Opérations, Paramètres & Appels AST' : 'Fichiers du Module'}
              </div>
              {#if symbol?.methods && symbol.methods.length > 0}
                {#each symbol.methods.slice(0, 20) as m}
                  <div class="p-1.5 rounded bg-white/[0.025] border border-white/5 space-y-1">
                    <div class="flex items-center justify-between gap-2 text-slate-100">
                      <span class="truncate">
                        <span class="text-purple-400">{m.visibility || '+'}</span>
                        <span class="text-sky-300">{m.is_async ? 'async ' : ''}</span>{m.name}({m.args || ''})
                      </span>
                      {#if m.returns}
                        <span class="text-[10px] text-emerald-300 shrink-0">-> {m.returns}</span>
                      {/if}
                    </div>
                    {#if m.calls && m.calls.length > 0}
                      <div class="text-[9.5px] text-slate-400 truncate">
                        ↳ appelle : {m.calls.slice(0, 6).join(', ')}
                      </div>
                    {/if}
                  </div>
                {/each}
              {:else if symbol && siblingSymbols.length > 0}
                {#each siblingSymbols.slice(0, 12) as sub}
                  <button
                    type="button"
                    onclick={() => jumpToSymbol(sub.id)}
                    class="w-full flex items-center justify-between text-left hover:text-sky-300 text-slate-300 cursor-pointer py-0.5"
                  >
                    <span class="truncate"><span class="text-purple-400">+</span> {sub.methods?.[0]?.signature || `${sub.name}()`}</span>
                    <span class="text-[10px] text-slate-500 shrink-0 ml-1">{sub.stereotype || sub.kind}</span>
                  </button>
                {/each}
              {:else if isFolderMode}
                {#each folderFiles.slice(0, 12) as f}
                  <button
                    type="button"
                    onclick={() => jumpToSymbol(f.id)}
                    class="w-full flex items-center justify-between text-left hover:text-sky-300 text-slate-300 cursor-pointer py-0.5"
                  >
                    <span class="truncate"><span class="text-sky-400">+</span> {f.name}</span>
                    <span class="text-[10px] text-slate-500 shrink-0">{f.layer}</span>
                  </button>
                {/each}
              {:else}
                <div class="text-slate-500 italic">
                  + flux_entrants: {incomingEdges.length} • flux_sortants: {outgoingEdges.length}
                </div>
              {/if}
            </div>
          </div>

          <!-- Interactive SVG Mini-DAG with relation labels -->
          <div class="rounded-xl border border-white/10 bg-[#070a12] p-2.5">
            <div class="flex items-center justify-between mb-1.5">
              <span class="text-[10px] font-mono uppercase text-sky-400 flex items-center gap-1">
                <GitBranch class="w-3 h-3" /> Mini-DAG Flux & Relations
              </span>
              <span class="text-[10px] text-slate-500">Entrants ({incomingEdges.length}) • Sortants ({outgoingEdges.length})</span>
            </div>
            <svg viewBox="0 0 360 154" class="w-full h-36 font-mono text-[9px]">
              <defs>
                <marker id="uml-arrow-in" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="5" markerHeight="5" orient="auto">
                  <path d="M 0 1 L 9 5 L 0 9 z" fill="#c084fc" />
                </marker>
                <marker id="uml-arrow-out" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="5" markerHeight="5" orient="auto">
                  <path d="M 0 1 L 9 5 L 0 9 z" fill="#38bdf8" />
                </marker>
              </defs>

              <!-- Inbound nodes (Left) -->
              {#if miniInNodes.length > 0}
                {#each miniInNodes as src, idx}
                  {@const y = (154 - miniInNodes.length * 29) / 2 + idx * 29 + 3}
                  <g
                    class="cursor-pointer"
                    onclick={() => jumpToSymbol(src.id)}
                    onkeydown={(e) => (e.key === 'Enter' || e.key === ' ') && jumpToSymbol(src.id)}
                    role="button"
                    tabindex="0"
                  >
                    <path d="M 96 {y + 11} L 128 77" fill="none" stroke={src.rel === 'violates' ? '#ef4444' : '#c084fc'} stroke-width="1.2" stroke-dasharray="3,2" marker-end="url(#uml-arrow-in)" />
                    <text x="112" y={y + 8} fill="#a78bfa" font-size="7" text-anchor="middle">{src.rel}</text>
                    <rect x="4" y={y} width="92" height="22" rx="4" fill="#0f172a" stroke="#a855f7" stroke-width="1" />
                    <text x="50" y={y + 14} fill="#e2e8f0" text-anchor="middle">{truncateSvg(src.label, 12)}</text>
                  </g>
                {/each}
              {:else}
                <text x="50" y="80" fill="#64748b" font-style="italic" text-anchor="middle">[Entrée]</text>
              {/if}

              <!-- Center Node -->
              <rect x="130" y="52" width="100" height="50" rx="6" fill="#0c192c" stroke="#38bdf8" stroke-width="1.8" />
              <text x="180" y="72" fill="#ffffff" font-weight="bold" font-size="10" text-anchor="middle">
                {truncateSvg(symbol ? symbol.name : selectedFolder || 'Root', 13)}
              </text>
              <text x="180" y="88" fill="#38bdf8" font-size="8" text-anchor="middle">
                {truncateSvg(symbol ? (symbol.stereotype || symbol.kind) : 'Folder', 14)}
              </text>

              <!-- Outbound nodes (Right) -->
              {#if miniOutNodes.length > 0}
                {#each miniOutNodes as tgt, idx}
                  {@const y = (154 - miniOutNodes.length * 29) / 2 + idx * 29 + 3}
                  <g
                    class="cursor-pointer"
                    onclick={() => jumpToSymbol(tgt.id)}
                    onkeydown={(e) => (e.key === 'Enter' || e.key === ' ') && jumpToSymbol(tgt.id)}
                    role="button"
                    tabindex="0"
                  >
                    <path d="M 230 77 L 262 {y + 11}" fill="none" stroke={tgt.rel === 'violates' ? '#ef4444' : '#38bdf8'} stroke-width="1.2" marker-end="url(#uml-arrow-out)" />
                    <text x="246" y={y + 8} fill="#7dd3fc" font-size="7" text-anchor="middle">{tgt.rel}</text>
                    <rect x="264" y={y} width="92" height="22" rx="4" fill="#0f172a" stroke="#38bdf8" stroke-width="1" />
                    <text x="310" y={y + 14} fill="#e2e8f0" text-anchor="middle">{truncateSvg(tgt.label, 12)}</text>
                  </g>
                {/each}
              {:else}
                <text x="310" y="80" fill="#64748b" font-style="italic" text-anchor="middle">[Feuille]</text>
              {/if}
            </svg>
          </div>
        {:else}
          <p class="text-slate-400 text-center py-8">Sélectionnez un symbole ou un dossier pour afficher son diagramme UML.</p>
        {/if}

      {:else if cockpitState.activeTab === 'relations'}
        <!-- Relation Filter & Type Chips -->
        <div class="space-y-2">
          <div class="relative">
            <Search class="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-2" />
            <input
              type="text"
              bind:value={relationQuery}
              placeholder="Filtrer les flux entrants / sortants..."
              class="w-full pl-8 pr-2.5 py-1.5 rounded-lg bg-white/[0.04] border border-white/10 text-xs text-slate-200 focus:outline-none focus:border-sky-500/50"
            />
          </div>
          {#if availableRelTypes.length > 1}
            <div class="flex flex-wrap gap-1">
              <button
                type="button"
                onclick={() => (relationTypeFilter = 'all')}
                class="px-2 py-0.5 rounded text-[10px] font-mono border cursor-pointer {relationTypeFilter === 'all' ? 'bg-sky-500/20 border-sky-500/40 text-sky-200' : 'bg-white/5 border-white/10 text-slate-400'}"
              >
                Tous
              </button>
              {#each availableRelTypes as rt}
                <button
                  type="button"
                  onclick={() => (relationTypeFilter = rt)}
                  class="px-2 py-0.5 rounded text-[10px] font-mono border cursor-pointer {relationTypeFilter === rt ? formatRelColor(rt) : 'bg-white/5 border-white/10 text-slate-400'}"
                >
                  {rt}
                </button>
              {/each}
            </div>
          {/if}
        </div>

        <!-- Inbound Callers -->
        <div class="space-y-1.5">
          <div class="flex items-center justify-between text-[10px] font-mono uppercase text-purple-300">
            <span class="flex items-center gap-1"><ArrowRight class="w-3 h-3" /> Flux Entrants ({filteredIncoming.length})</span>
          </div>
          {#if filteredIncoming.length === 0}
            <p class="text-[11px] text-slate-500 italic">Aucun appelant entrant.</p>
          {:else}
            <div class="space-y-1 max-h-56 overflow-y-auto pr-1">
              {#each filteredIncoming as edge}
                {@const src = nodeMap.get(edge.source)}
                <button
                  type="button"
                  onclick={() => jumpToSymbol(edge.source)}
                  class="w-full flex items-center justify-between gap-2 px-2.5 py-1.5 rounded-lg bg-white/[0.03] hover:bg-purple-500/15 border border-white/5 hover:border-purple-500/40 text-left cursor-pointer transition-colors"
                >
                  <div class="min-w-0">
                    <div class="text-[11px] font-mono text-slate-100 truncate">
                      {src?.has_security_violation ? '🚨 ' : ''}{src?.name || edge.source.replace('file::', '')}
                    </div>
                    <div class="text-[9.5px] text-slate-400 truncate">
                      {src ? `${src.layer} • ${src.file_path}:${src.line_number || 1}` : edge.source}
                    </div>
                    {#if edge.transmitted_data}
                      <div class="text-[9.5px] font-mono text-amber-300 truncate">📦 {edge.transmitted_data}</div>
                    {/if}
                  </div>
                  <span class="px-1.5 py-0.5 rounded text-[9px] font-mono border shrink-0 {formatRelColor(edge.relation)}">
                    {normalizeEdgeRelation(edge.relation || edge.edge_type)}
                  </span>
                </button>
              {/each}
            </div>
          {/if}
        </div>

        <!-- Outbound Callees -->
        <div class="space-y-1.5 pt-2 border-t border-white/10">
          <div class="flex items-center justify-between text-[10px] font-mono uppercase text-sky-300">
            <span class="flex items-center gap-1"><ArrowLeft class="w-3 h-3" /> Flux Sortants ({filteredOutgoing.length})</span>
          </div>
          {#if filteredOutgoing.length === 0}
            <p class="text-[11px] text-slate-500 italic">Aucune dépendance sortante.</p>
          {:else}
            <div class="space-y-1 max-h-56 overflow-y-auto pr-1">
              {#each filteredOutgoing as edge}
                {@const tgt = nodeMap.get(edge.target)}
                <button
                  type="button"
                  onclick={() => jumpToSymbol(edge.target)}
                  class="w-full flex items-center justify-between gap-2 px-2.5 py-1.5 rounded-lg bg-white/[0.03] hover:bg-sky-500/15 border border-white/5 hover:border-sky-500/40 text-left cursor-pointer transition-colors"
                >
                  <div class="min-w-0">
                    <div class="text-[11px] font-mono text-slate-100 truncate">
                      {tgt?.has_security_violation ? '🚨 ' : ''}{tgt?.name || edge.target.replace('file::', '')}
                    </div>
                    <div class="text-[9.5px] text-slate-400 truncate">
                      {tgt ? `${tgt.layer} • ${tgt.file_path}:${tgt.line_number || 1}` : edge.target}
                    </div>
                    {#if edge.transmitted_data}
                      <div class="text-[9.5px] font-mono text-amber-300 truncate">📦 {edge.transmitted_data}</div>
                    {/if}
                  </div>
                  <span class="px-1.5 py-0.5 rounded text-[9px] font-mono border shrink-0 {formatRelColor(edge.relation)}">
                    {normalizeEdgeRelation(edge.relation || edge.edge_type)}
                  </span>
                </button>
              {/each}
            </div>
          {/if}
        </div>

      {:else if cockpitState.activeTab === 'cve'}
        <div class="space-y-2">
          <div class="flex items-center justify-between gap-2">
            {#if activeAnomalies.length > 0}
              <div class="flex flex-1 gap-1 p-1 rounded-lg bg-black/30 border border-white/10 text-[10px]">
                <button
                  type="button"
                  onclick={() => (cveScope = 'target')}
                  class="flex-1 py-1 rounded cursor-pointer font-semibold {cveScope === 'target' ? 'bg-rose-500/20 text-rose-300' : 'text-slate-400'}"
                >
                  Cible ({activeAnomalies.length})
                </button>
                <button
                  type="button"
                  onclick={() => (cveScope = 'project')}
                  class="flex-1 py-1 rounded cursor-pointer font-semibold {cveScope === 'project' ? 'bg-rose-500/20 text-rose-300' : 'text-slate-400'}"
                >
                  Projet ({cockpitState.allViolations.length})
                </button>
              </div>
            {/if}
            <button
              type="button"
              onclick={() => (cockpitState.isIgnoredCweModalOpen = true)}
              class="px-2 py-1.5 rounded-lg bg-amber-500/10 hover:bg-amber-500/20 border border-amber-500/30 text-[10px] font-mono text-amber-300 cursor-pointer shrink-0"
              title="Gérer les CWE ignorées"
            >
              Ignorées ({cockpitState.settings.ignoredCwes.length})
            </button>
          </div>

          <!-- CVE Search + Language Filters -->
          <div class="relative">
            <Search class="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-2" />
            <input
              type="text"
              bind:value={cveQuery}
              placeholder="Filtrer CWE, règle SAST, fichier..."
              class="w-full pl-8 pr-2.5 py-1.5 rounded-lg bg-white/[0.04] border border-white/10 text-xs text-slate-200 focus:outline-none focus:border-rose-500/50"
            />
          </div>
          <div class="flex flex-wrap gap-1">
            {#each (['ALL', 'Rust', 'Solidity', 'TS/JS', 'Python', 'C#', 'Zig'] as const) as lang}
              <button
                type="button"
                onclick={() => (cveLangFilter = lang)}
                class="px-1.5 py-0.5 rounded text-[9.5px] font-mono border cursor-pointer {cveLangFilter === lang ? 'bg-rose-500/20 border-rose-500/40 text-rose-200 font-bold' : 'bg-white/5 border-white/10 text-slate-400 hover:text-white'}"
              >
                {lang === 'ALL' ? 'Tous' : lang}
              </button>
            {/each}
          </div>
        </div>

        {#if displayedCves.length === 0}
          <div class="py-10 text-center text-emerald-400 space-y-1.5">
            <ShieldAlert class="w-8 h-8 mx-auto opacity-80" />
            <p class="font-semibold">Aucune vulnérabilité SAST détectée</p>
          </div>
        {:else}
          <div class="space-y-2">
            {#each displayedCves as cve}
              {@const isLines = isLinesExceededAnomaly(cve)}
              <div class="p-2.5 rounded-lg {isLines ? 'bg-orange-500/5 border-orange-500/30' : 'bg-rose-500/5 border-rose-500/25'} border space-y-1.5">
                <div class="flex items-center justify-between gap-2">
                  <span class="px-1.5 py-0.5 rounded text-[10px] font-mono font-bold border {isLines ? 'bg-orange-500/20 text-orange-300 border-orange-500/40' : 'bg-rose-500/20 text-rose-300 border-rose-500/40'}">
                    {isLines ? '⚠️ ' : '🚨 '}{cve.cve_id || cve.rule_id}
                  </span>
                  <span class="text-[10px] font-mono {isLines ? 'text-orange-300' : 'text-slate-400'}">
                    {cve.severity} • L{cve.line_number}
                  </span>
                </div>
                <div class="text-[11px] font-semibold text-white">{cve.title || cve.rule_id}</div>
                <p class="text-[11px] text-slate-300 leading-snug">{cve.description || cve.message}</p>
                {#if cve.transmitted_data}
                  <div class="text-[10px] font-mono text-amber-300 bg-amber-500/10 px-1.5 py-0.5 rounded">
                    📦 Donnée transmise : {cve.transmitted_data} ({cve.transmitted_type || 'Untyped'})
                  </div>
                {/if}
                {#if cve.remediation}
                  <div class="text-[10px] text-emerald-300/90 bg-emerald-500/10 px-2 py-1 rounded">
                    🛡️ {cve.remediation}
                  </div>
                {/if}
                <div class="text-[10px] font-mono text-slate-500 truncate">{cve.file_path}</div>
                <div class="flex gap-1.5 pt-1">
                  <button
                    type="button"
                    onclick={() => (cockpitState.isBountyModalOpen = true)}
                    class="flex items-center gap-1 px-2 py-1 rounded bg-amber-500/15 hover:bg-amber-500/25 border border-amber-500/35 text-amber-300 text-[10px] font-medium cursor-pointer"
                  >
                    <Bug class="w-3 h-3" /> Préparer PoC
                  </button>
                  <button
                    type="button"
                    onclick={() => ignoreCve(cve)}
                    class="flex items-center gap-1 px-2 py-1 rounded bg-white/5 hover:bg-slate-700/60 border border-white/10 text-slate-300 text-[10px] font-medium cursor-pointer ml-auto"
                    title="Masquer cette règle CWE/SAST"
                  >
                    Ignorer
                  </button>
                </div>
              </div>
            {/each}
          </div>
        {/if}

      {:else if cockpitState.activeTab === 'tasks'}
        <div class="flex items-center justify-between gap-2">
          <span class="text-[10px] font-mono uppercase text-slate-400">
            Tâches Actives ({cockpitState.tasks.length})
          </span>
          <div class="flex items-center gap-1">
            <button
              type="button"
              onclick={() => (cockpitState.isTasksModalOpen = true)}
              class="px-2 py-1 rounded bg-indigo-500/20 hover:bg-indigo-500/30 border border-indigo-500/35 text-[10px] text-indigo-200 font-semibold cursor-pointer"
            >
              Tableau Complet
            </button>
            <button
              type="button"
              onclick={refreshTasks}
              class="flex items-center gap-1 px-2 py-1 rounded bg-white/5 hover:bg-white/10 border border-white/10 text-[10px] text-slate-300 cursor-pointer"
            >
              <RefreshCw class="w-3 h-3 {tasksLoading ? 'animate-spin' : ''}" />
              Actualiser
            </button>
          </div>
        </div>

        {#if tasksError}
          <p class="text-[11px] text-rose-400">{tasksError}</p>
        {:else if cockpitState.tasks.length === 0}
          <div class="py-10 text-center text-slate-400 space-y-1.5">
            <Clock class="w-7 h-7 mx-auto opacity-60" />
            <p>Aucune tâche active dans le workspace.</p>
          </div>
        {:else}
          <div class="space-y-2">
            {#each cockpitState.tasks as task}
              <div class="p-2.5 rounded-lg bg-white/[0.03] border border-white/10 space-y-1.5">
                <div class="flex items-start justify-between gap-2">
                  <div class="font-semibold text-white text-[11px] flex items-center gap-1.5">
                    <span>{formatTaskKindIcon(task.kind)}</span>
                    <span>{task.title}</span>
                  </div>
                  <span class="px-1.5 py-0.5 rounded text-[9px] font-mono uppercase {task.status === 'done' ? 'bg-emerald-500/20 text-emerald-300' : task.status === 'in_progress' ? 'bg-sky-500/20 text-sky-300' : task.status === 'cancelled' ? 'bg-rose-500/20 text-rose-300' : 'bg-slate-700/60 text-slate-300'}">
                    {task.status}
                  </span>
                </div>
                {#if task.agent_name || task.agent_id}
                  <div class="flex items-center gap-1">
                    <span
                      class="px-1.5 py-0.5 rounded text-[9px] font-semibold"
                      style="background-color: {task.color || '#38bdf8'}22; color: {task.color || '#38bdf8'}; border: 1px solid {task.color || '#38bdf8'}44;"
                    >
                      🤖 {task.agent_name || task.agent_id}
                    </span>
                  </div>
                {/if}
                {#if task.readme_summary}
                  <div class="text-[10px] text-slate-400 italic line-clamp-2">
                    {task.readme_summary}
                  </div>
                {/if}
                {#if task.target_symbol || task.target_file}
                  <button
                    type="button"
                    onclick={() => (task.target_symbol || task.target_file) && jumpToSymbol(task.target_symbol || task.target_file || '')}
                    class="text-[10px] font-mono text-sky-400 hover:underline flex items-center gap-1 cursor-pointer truncate max-w-full"
                  >
                    <FileCode2 class="w-3 h-3 shrink-0" />
                    <span class="truncate">{task.target_symbol || task.target_file}</span>
                  </button>
                {/if}
                <div class="w-full h-1.5 rounded bg-black/40 overflow-hidden">
                  <div class="h-full bg-emerald-400 transition-all" style="width: {task.progress || 0}%"></div>
                </div>
                <div class="flex gap-1.5 pt-0.5">
                  {#if task.status !== 'in_progress' && task.status !== 'done'}
                    <button
                      type="button"
                      onclick={() => setTaskStatus(task, 'in_progress')}
                      class="flex items-center gap-1 px-2 py-0.5 rounded bg-sky-500/15 hover:bg-sky-500/25 border border-sky-500/30 text-sky-300 text-[10px] cursor-pointer"
                    >
                      <Play class="w-2.5 h-2.5" /> Démarrer
                    </button>
                  {/if}
                  {#if task.status !== 'done'}
                    <button
                      type="button"
                      onclick={() => setTaskStatus(task, 'done')}
                      class="flex items-center gap-1 px-2 py-0.5 rounded bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-500/30 text-emerald-300 text-[10px] cursor-pointer"
                    >
                      <CheckCircle2 class="w-2.5 h-2.5" /> Terminer
                    </button>
                  {/if}
                </div>
              </div>
            {/each}
          </div>
        {/if}
      {/if}
    </div>
  </aside>
{/if}
