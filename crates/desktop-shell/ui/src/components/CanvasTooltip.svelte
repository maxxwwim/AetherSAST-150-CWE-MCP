<script lang="ts">
  import { cockpitState, normalizeEdgeRelation, getNodeAlertKind, isLinesExceededAnomaly } from '../state/graphState.svelte';
  import { matchVisualNodeRule } from '../engine/visualPlugins';
  import { ShieldAlert, FileCode2, ArrowRight, ArrowLeft, Database, Globe } from '@lucide/svelte';

  const node = $derived(cockpitState.hoveredSymbol);
  const pos = $derived(cockpitState.hoverScreenPos);

  const isIgnored = (r?: string, c?: string) => cockpitState.isCweIgnored(r, c);
  const alertKind = $derived(getNodeAlertKind(node, isIgnored));
  const hasSec = $derived(alertKind === 'security');
  const hasLinesWarn = $derived(alertKind === 'lines_exceeded');

  // Active visual plugin matched rule & Frontend -> Blood DB gradient position
  const matchedVisualRule = $derived.by(() => {
    if (!node) return null;
    const rules = cockpitState.activeVisualPluginPack?.node_rules;
    if (!rules || rules.length === 0) return null;
    return matchVisualNodeRule(node, rules);
  });

  // Pipeline depth [0..100%] from Frontend (0% Cyan) -> Blood DB (100% Crimson/Blood)
  const pipelineDepthPct = $derived.by(() => {
    if (!node) return 50;
    const id = String(matchedVisualRule?.id || '').toLowerCase();
    const fp = String(node.file_path || '').toLowerCase();
    const layer = String(node.layer || '').toLowerCase();
    if (id.includes('blood-db') || id.includes('postgres') || layer === 'database' || fp.includes('models/') || fp.includes('migrations/') || fp.includes('config/db')) return 98;
    if (id.includes('nft') || id.includes('web3') || fp.includes('wallet')) return 84;
    if (id.includes('pixels') || id.includes('economy') || id.includes('token') || fp.includes('economy') || fp.includes('trade') || fp.includes('marketplace')) return 72;
    if (id.includes('logic') || fp.includes('controllers/') || fp.includes('services/') || fp.includes('minigames/')) return 58;
    if (id.includes('auth') || id.includes('jwt') || fp.includes('auth')) return 44;
    if (id.includes('guard') || fp.includes('validators/') || fp.includes('middleware/')) return 34;
    if (id.includes('endpoint') || id.includes('route') || fp.includes('routes/') || fp.includes('socket.js')) return 20;
    if (id.includes('client') || layer === 'ui' || fp.includes('frontend/')) return 4;
    return 50;
  });

  const effectiveAnomalies = $derived.by(() => {
    if (!node) return [];
    const seen = new Set<string>();
    const out: typeof node.anomalies = [];
    const pushAll = (arr?: typeof node.anomalies) => {
      if (!arr) return;
      for (const a of arr) {
        if (isIgnored(a.rule_id, a.cve_id)) continue;
        const k = `${a.line_number || 0}|${String(a.rule_id || a.cve_id || '').toUpperCase()}`;
        if (!seen.has(k)) {
          seen.add(k);
          out.push(a);
        }
      }
    };
    if (node.is_file && node.file_path) {
      for (const n of cockpitState.graph.nodes) {
        if (!n.is_file && n.file_path === node.file_path) pushAll(n.anomalies);
      }
    }
    pushAll(node.anomalies);
    return out;
  });
  const primaryAnomaly = $derived.by(() => {
    if (effectiveAnomalies.length === 0) return null;
    if (hasSec) return effectiveAnomalies.find((a) => !isLinesExceededAnomaly(a)) || effectiveAnomalies[0];
    return effectiveAnomalies[0];
  });
  const anomaliesCount = $derived(
    hasSec
      ? effectiveAnomalies.filter((a) => !isLinesExceededAnomaly(a)).length
      : effectiveAnomalies.length
  );

  // Child endpoints inside the same file when hovering a file/router/controller node
  const fileEndpoints = $derived.by(() => {
    if (!node || node.metadata?.endpoint || !node.file_path) return [];
    const out: { method: string; path: string; access: string; inputsCount: number }[] = [];
    const seen = new Set<string>();
    for (const n of cockpitState.graph.nodes) {
      if (n.file_path !== node.file_path || !n.metadata?.endpoint) continue;
      const ep = n.metadata.endpoint;
      const method = (ep.method || (n.symbol_type === 'ws_endpoint' ? 'WS' : 'REQ')).toUpperCase();
      const path = ep.path || n.name;
      const key = `${method}:${path}`;
      if (seen.has(key)) continue;
      seen.add(key);
      out.push({
        method,
        path,
        access: String(ep.access_level || n.metadata.access_level || '').toLowerCase(),
        inputsCount: ep.inputs?.length || 0,
      });
      if (out.length >= 5) break;
    }
    return out;
  });

  // Data fields / DB columns / method parameters exposed by this node (or its file children)
  const dataFields = $derived.by(() => {
    if (!node) return [] as { name: string; type: string }[];
    const out: { name: string; type: string }[] = [];
    const seen = new Set<string>();
    const pushAttr = (name?: string, type?: string) => {
      const clean = (name || '').trim();
      if (!clean || seen.has(clean)) return;
      seen.add(clean);
      out.push({ name: clean, type: (type || '').trim() });
    };
    if (node.attributes && node.attributes.length > 0) {
      for (const a of node.attributes) {
        pushAttr(a.name, a.attr_type || a.type);
        if (out.length >= 8) break;
      }
    }
    if (out.length < 6 && node.is_file && node.file_path) {
      for (const n of cockpitState.graph.nodes) {
        if (n.file_path !== node.file_path || !n.attributes) continue;
        for (const a of n.attributes) {
          pushAttr(a.name, a.attr_type || a.type);
          if (out.length >= 8) break;
        }
        if (out.length >= 8) break;
      }
    }
    return out;
  });

  const hoverLinks = $derived.by(() => {
    if (!node) {
      return {
        incoming: [] as { name: string; rel: string; detail: string }[],
        outgoing: [] as { name: string; rel: string; detail: string }[],
        callsIn: 0,
        callsOut: 0,
        imports: 0,
        data: 0,
      };
    }
    const incoming: { name: string; rel: string; detail: string }[] = [];
    const outgoing: { name: string; rel: string; detail: string }[] = [];
    let callsIn = 0;
    let callsOut = 0;
    let imports = 0;
    let data = 0;
    const seenIn = new Set<string>();
    const seenOut = new Set<string>();

    const incident = cockpitState.incidentEdges(node.id);
    for (let i = 0; i < incident.length; i++) {
      const e = incident[i];
      if (e.source !== node.id && e.target !== node.id) continue;
      const rel = normalizeEdgeRelation(e.relation || e.edge_type);
      if (rel === 'contains') continue;
      if (rel === 'imports' || rel === 'inherits') imports++;
      else if (rel === 'queries' || rel === 'submits' || rel === 'network' || rel === 'realtime') data++;

      const rawDetail = String(e.label || e.order_label || '').replace(/^Appel\s+/i, '').trim();

      if (e.target === node.id && e.source !== node.id) {
        if (rel === 'calls') callsIn++;
        const srcNode = cockpitState.getNodeById(e.source);
        const srcEp = srcNode?.metadata?.endpoint;
        const srcName = srcEp?.path
          ? `${srcEp.method || 'REQ'} ${srcEp.path}`
          : srcNode?.name || e.source.split('::').pop() || e.source;
        const key = `${srcName}:${rel}`;
        if (!seenIn.has(key) && incoming.length < 5) {
          seenIn.add(key);
          incoming.push({ name: srcName, rel, detail: rawDetail && rawDetail !== srcName ? rawDetail : '' });
        }
      } else if (e.source === node.id && e.target !== node.id) {
        if (rel === 'calls') callsOut++;
        const dstNode = cockpitState.getNodeById(e.target);
        const dstEp = dstNode?.metadata?.endpoint;
        const dstName = dstEp?.path
          ? `${dstEp.method || 'REQ'} ${dstEp.path}`
          : dstNode?.name || e.target.split('::').pop() || e.target;
        const key = `${dstName}:${rel}`;
        if (!seenOut.has(key) && outgoing.length < 5) {
          seenOut.add(key);
          outgoing.push({ name: dstName, rel, detail: rawDetail && rawDetail !== dstName ? rawDetail : '' });
        }
      }
    }
    return { incoming, outgoing, callsIn, callsOut, imports, data };
  });

  const endpointDoc = $derived(node?.metadata?.endpoint || null);
  const accessLevel = $derived(
    String(node?.metadata?.access_level || endpointDoc?.access_level || '').toLowerCase()
  );

  const signaturePreview = $derived.by(() => {
    if (!node) return '';
    if (node.methods && node.methods.length > 0) {
      return node.methods[0].signature || `${node.methods[0].name}(${node.methods[0].args || ''})`;
    }
    return '';
  });

  const cleanSummary = $derived.by(() => {
    const raw = (node?.docstring || endpointDoc?.summary || '').trim();
    if (!raw) return '';
    const cleaned = raw.replace(/^[\/\*#\s]+/gm, '').trim();
    return cleaned.split('\n')[0].slice(0, 140);
  });

  const relBadgeLabel = (rel: string) => {
    if (rel === 'network' || rel === 'submits') return 'HTTP';
    if (rel === 'realtime') return 'WS';
    if (rel === 'queries') return 'DB';
    if (rel === 'calls') return 'CALL';
    if (rel === 'imports') return 'IMP';
    return rel.toUpperCase().slice(0, 4);
  };

  const stylePos = $derived.by(() => {
    const vw = typeof window !== 'undefined' ? window.innerWidth : 1280;
    const vh = typeof window !== 'undefined' ? window.innerHeight : 800;
    const w = 368;
    const h = 320;
    let x = pos.x + 24;
    if (x + w > vw - 16) x = pos.x - w - 24;
    x = Math.max(12, Math.min(vw - w - 12, x));

    let y = pos.y - 70;
    if (y + h > vh - 32) y = vh - h - 32;
    y = Math.max(52, y);
    return `left:${Math.round(x)}px; top:${Math.round(y)}px;`;
  });

  const accentBorderStyle = $derived.by(() => {
    if (hasSec || hasLinesWarn) return '';
    if (matchedVisualRule?.color) {
      return `border-color: ${matchedVisualRule.color}aa; box-shadow: 0 14px 40px rgba(0,0,0,0.88), 0 0 18px ${matchedVisualRule.color}33;`;
    }
    return '';
  });
</script>

{#if node}
  <div
    class="fixed z-50 w-[368px] pointer-events-none rounded-xl bg-[#080b13]/96 backdrop-blur-xl border shadow-[0_14px_40px_rgba(0,0,0,0.88)] p-3 space-y-2 text-xs transition-transform duration-75 {hasSec ? 'border-rose-500/75' : hasLinesWarn ? 'border-amber-500/70' : 'border-sky-500/40'}"
    style="{stylePos} {accentBorderStyle}"
  >
    <!-- Header + Stage Badges -->
    <div class="flex items-start justify-between gap-2">
      <div class="min-w-0">
        <div class="flex items-center flex-wrap gap-1.5">
          {#if matchedVisualRule}
            <span
              class="px-1.5 py-0.5 rounded text-[9px] font-mono font-bold border"
              style="color:{matchedVisualRule.color}; border-color:{matchedVisualRule.color}88; background:{matchedVisualRule.color}22;"
            >
              {matchedVisualRule.badge || matchedVisualRule.label}
            </span>
          {/if}
          <span class="px-1.5 py-0.5 rounded text-[9px] font-mono bg-sky-500/15 text-sky-300 border border-sky-500/30">
            {node.stereotype || `«${node.kind}»`}
          </span>
          {#if accessLevel === 'admin'}
            <span class="px-1.5 py-0.5 rounded text-[9px] font-mono font-bold bg-rose-500/20 text-rose-300 border border-rose-500/50">
              🔒 ADMIN
            </span>
          {:else if accessLevel === 'player'}
            <span class="px-1.5 py-0.5 rounded text-[9px] font-mono font-bold bg-cyan-500/20 text-cyan-300 border border-cyan-500/50">
              🎮 JOUEUR
            </span>
          {:else if accessLevel === 'public'}
            <span class="px-1.5 py-0.5 rounded text-[9px] font-mono font-bold bg-emerald-500/20 text-emerald-300 border border-emerald-500/50">
              🌐 PUBLIC
            </span>
          {:else}
            <span class="px-1.5 py-0.5 rounded text-[9px] font-mono bg-white/5 text-slate-300 border border-white/10 uppercase">
              {node.layer}
            </span>
          {/if}
        </div>
        <div class="text-xs font-bold text-white truncate mt-1">{node.name}</div>
        <div class="text-[10px] font-mono text-slate-400 truncate flex items-center gap-1">
          <FileCode2 class="w-2.5 h-2.5 shrink-0" />
          <span>{node.file_path}{node.line_number ? `:${node.line_number}` : ''}</span>
        </div>
      </div>
      <div class="text-right font-mono text-[10px] text-slate-400 shrink-0">
        <div class={hasLinesWarn ? 'text-amber-400 font-bold' : ''}>
          {node.loc || 1}{node.metadata?.max_lines_limit ? ` / ${node.metadata.max_lines_limit}` : ''} LOC
        </div>
        <div class={(node.cyclomatic_complexity || 1) >= 10 ? 'text-amber-300 font-bold' : ''}>
          CC {node.cyclomatic_complexity || 1}
        </div>
      </div>
    </div>

    <!-- Frontend -> Blood DB Gradient Progress Bar -->
    <div class="space-y-0.5">
      <div class="flex items-center justify-between text-[8.5px] font-mono tracking-wider uppercase">
        <span class="text-sky-300">Frontend</span>
        <span class="text-fuchsia-300">Auth / Logic / Tokens</span>
        <span class="text-red-500 font-bold">Blood DB</span>
      </div>
      <div class="relative h-1.5 rounded-full overflow-visible bg-slate-900 border border-white/10">
        <div
          class="absolute inset-0 rounded-full"
          style="background: linear-gradient(90deg, #38bdf8 0%, #6366f1 22%, #a855f7 40%, #d946ef 56%, #f43f5e 74%, #dc2626 88%, #991b1b 100%);"
        ></div>
        <div
          class="absolute top-1/2 -translate-y-1/2 -translate-x-1/2 w-2.5 h-2.5 rounded-full bg-white border-2 border-black shadow-[0_0_8px_#fff]"
          style="left: {pipelineDepthPct}%;"
        ></div>
      </div>
    </div>

    <!-- Direct Endpoint Request / Payload / Middlewares -->
    {#if endpointDoc}
      <div class="p-2 rounded-lg bg-black/60 border border-white/10 space-y-1.5 text-[10px]">
        {#if endpointDoc.path || endpointDoc.method}
          <div class="flex items-center gap-1.5 font-mono">
            <Globe class="w-3 h-3 text-violet-400 shrink-0" />
            <span class="px-1.5 py-0.5 rounded bg-violet-500/25 border border-violet-400/50 text-violet-200 font-bold text-[9.5px]">
              {(endpointDoc.method || 'WS').toUpperCase()}
            </span>
            <span class="text-white font-semibold truncate">{endpointDoc.path || node.name}</span>
          </div>
        {/if}
        {#if endpointDoc.middlewares && endpointDoc.middlewares.length > 0}
          <div class="flex flex-wrap gap-1">
            {#each endpointDoc.middlewares.slice(0, 5) as mw}
              <span class="px-1.5 py-0.2 rounded bg-fuchsia-500/15 border border-fuchsia-400/35 font-mono text-[8.5px] text-fuchsia-200">
                🛡️ {mw}
              </span>
            {/each}
          </div>
        {/if}
        {#if endpointDoc.inputs && endpointDoc.inputs.length > 0}
          <div>
            <div class="text-[9px] font-mono uppercase text-cyan-300 mb-0.5">📥 Données entrantes ({endpointDoc.inputs.length})</div>
            <div class="flex flex-wrap gap-1">
              {#each endpointDoc.inputs.slice(0, 6) as inp}
                <span class="px-1.5 py-0.5 rounded bg-cyan-500/10 border border-cyan-500/30 font-mono text-[9px] text-cyan-200">
                  {inp.name}{inp.required ? '' : '?'}: <span class="text-slate-300">{inp.field_type || 'any'}</span>
                </span>
              {/each}
              {#if endpointDoc.inputs.length > 6}
                <span class="text-[9px] text-slate-400 font-mono">+{endpointDoc.inputs.length - 6}</span>
              {/if}
            </div>
          </div>
        {/if}
        {#if endpointDoc.outputs && endpointDoc.outputs.length > 0}
          <div>
            <div class="text-[9px] font-mono uppercase text-rose-300 mb-0.5">📤 Réponse / Sortie</div>
            <div class="flex flex-wrap gap-1">
              {#each endpointDoc.outputs.slice(0, 4) as out}
                <span class="px-1.5 py-0.5 rounded bg-rose-500/10 border border-rose-500/30 font-mono text-[9px] text-rose-200 truncate max-w-[320px]">
                  {out}
                </span>
              {/each}
            </div>
          </div>
        {/if}
      </div>
    {:else if fileEndpoints.length > 0}
      <!-- Routes / Requests exposed inside this file -->
      <div class="p-2 rounded-lg bg-black/60 border border-violet-500/25 space-y-1 text-[10px]">
        <div class="flex items-center gap-1 text-[9px] font-mono uppercase text-violet-300">
          <Globe class="w-3 h-3 shrink-0" />
          <span>Requêtes / Events exposés ({fileEndpoints.length})</span>
        </div>
        <div class="space-y-0.5">
          {#each fileEndpoints as ep}
            <div class="flex items-center justify-between gap-1.5 font-mono text-[9.5px]">
              <div class="flex items-center gap-1 min-w-0">
                <span class="px-1 rounded bg-violet-500/20 border border-violet-400/40 text-violet-200 font-bold text-[8.5px] shrink-0">{ep.method}</span>
                <span class="text-slate-100 truncate">{ep.path}</span>
              </div>
              {#if ep.inputsCount > 0}
                <span class="text-[8.5px] text-cyan-300 shrink-0">{ep.inputsCount} champs</span>
              {/if}
            </div>
          {/each}
        </div>
      </div>
    {:else if signaturePreview}
      <pre class="px-2 py-1 rounded bg-black/55 border border-white/10 font-mono text-[10px] text-sky-300 truncate">{signaturePreview}</pre>
    {/if}

    <!-- Data Fields / DB Model Columns -->
    {#if dataFields.length > 0}
      <div class="p-2 rounded-lg bg-black/55 border border-red-500/25 space-y-1">
        <div class="flex items-center gap-1 text-[9px] font-mono uppercase text-red-300">
          <Database class="w-3 h-3 shrink-0" />
          <span>Champs / Colonnes Data ({dataFields.length})</span>
        </div>
        <div class="flex flex-wrap gap-1">
          {#each dataFields as fld}
            <span class="px-1.5 py-0.5 rounded bg-red-950/60 border border-red-500/30 font-mono text-[9px] text-red-200">
              {fld.name}{#if fld.type}: <span class="text-slate-300">{fld.type}</span>{/if}
            </span>
          {/each}
        </div>
      </div>
    {/if}

    {#if cleanSummary}
      <p class="text-[11px] text-slate-300 italic line-clamp-2 border-l-2 border-sky-400/50 pl-2">{cleanSummary}</p>
    {/if}

    <!-- Live Incoming / Outgoing Requests & Calls -->
    {#if hoverLinks.incoming.length > 0 || hoverLinks.outgoing.length > 0}
      <div class="pt-1.5 border-t border-white/10 space-y-1.5">
        <div class="flex flex-wrap items-center gap-1.5 text-[9.5px] font-mono">
          <span class="px-1.5 py-0.5 rounded bg-sky-500/15 text-sky-300 border border-sky-500/30">
            ← {hoverLinks.callsIn} entrants
          </span>
          <span class="px-1.5 py-0.5 rounded bg-rose-500/15 text-rose-300 border border-rose-500/30">
            ➔ {hoverLinks.callsOut} sortants
          </span>
          {#if hoverLinks.imports > 0}
            <span class="px-1.5 py-0.5 rounded bg-amber-500/15 text-amber-300 border border-amber-500/30">
              📦 {hoverLinks.imports} imports
            </span>
          {/if}
          {#if hoverLinks.data > 0}
            <span class="px-1.5 py-0.5 rounded bg-red-500/20 text-red-300 border border-red-500/40">
              🩸 {hoverLinks.data} flux data
            </span>
          {/if}
        </div>
        {#if hoverLinks.incoming.length > 0}
          <div class="space-y-0.5 text-[9.5px] font-mono text-sky-200/95">
            {#each hoverLinks.incoming.slice(0, 3) as item}
              <div class="flex items-center gap-1 truncate">
                <ArrowLeft class="w-2.5 h-2.5 text-sky-400 shrink-0" />
                <span class="px-1 rounded bg-sky-500/20 border border-sky-400/35 text-[8px] text-sky-200 shrink-0">{relBadgeLabel(item.rel)}</span>
                <span class="truncate">{item.name}</span>
                {#if item.detail}
                  <span class="text-slate-400 text-[8.5px] truncate">({item.detail})</span>
                {/if}
              </div>
            {/each}
          </div>
        {/if}
        {#if hoverLinks.outgoing.length > 0}
          <div class="space-y-0.5 text-[9.5px] font-mono text-rose-200/95">
            {#each hoverLinks.outgoing.slice(0, 3) as item}
              <div class="flex items-center gap-1 truncate">
                <ArrowRight class="w-2.5 h-2.5 text-red-400 shrink-0" />
                <span class="px-1 rounded bg-red-500/20 border border-red-400/35 text-[8px] text-red-200 shrink-0">{relBadgeLabel(item.rel)}</span>
                <span class="truncate">{item.name}</span>
                {#if item.detail}
                  <span class="text-slate-400 text-[8.5px] truncate">({item.detail})</span>
                {/if}
              </div>
            {/each}
          </div>
        {/if}
      </div>
    {/if}

    {#if hasSec}
      <div class="p-2 rounded-lg bg-rose-950/75 border border-rose-500/60 space-y-1">
        <div class="flex items-center justify-between gap-1.5">
          <span class="flex items-center gap-1 text-[10px] font-bold text-rose-200">
            <ShieldAlert class="w-3.5 h-3.5 text-rose-400" />
            🚨 {primaryAnomaly ? (primaryAnomaly.severity || 'CRITICAL').toUpperCase() : 'SAST ALERT'}
          </span>
          <span class="px-1.5 py-0.5 rounded bg-rose-500/30 text-rose-200 font-mono text-[9.5px] font-bold">
            {primaryAnomaly ? (primaryAnomaly.cve_id || primaryAnomaly.rule_id) : 'CWE-SAST'}
            {#if anomaliesCount > 1}(+{anomaliesCount - 1}){/if}
          </span>
        </div>
        <p class="text-[10.5px] text-rose-100/95 leading-snug line-clamp-2">
          {primaryAnomaly?.description || primaryAnomaly?.message || 'Vulnérabilité détectée sur ce fichier — cliquez pour inspecter.'}
        </p>
      </div>
    {:else if hasLinesWarn}
      <div class="p-2 rounded-lg bg-amber-950/75 border border-amber-500/60 space-y-1">
        <div class="flex items-center justify-between gap-1.5">
          <span class="flex items-center gap-1 text-[10px] font-bold text-amber-200">
            <ShieldAlert class="w-3.5 h-3.5 text-amber-400" />
            ⚠️ DÉPASSEMENT CONTRAT LIGNES
          </span>
          <span class="px-1.5 py-0.5 rounded bg-amber-500/30 text-amber-200 font-mono text-[9.5px] font-bold">
            {node.loc || 0} / {node.metadata?.max_lines_limit || 300} L
          </span>
        </div>
        <p class="text-[10.5px] text-amber-100/95 leading-snug line-clamp-2">
          {primaryAnomaly?.description || primaryAnomaly?.message || 'Ce fichier dépasse la limite de lignes du contrat BLAKE3 — modifiable depuis l’Inspecteur.'}
        </p>
      </div>
    {/if}
  </div>
{/if}
