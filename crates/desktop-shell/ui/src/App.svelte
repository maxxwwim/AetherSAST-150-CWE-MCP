<script lang="ts">
  import HeaderDeck from './components/HeaderDeck.svelte';
  import AetherCanvas from './components/AetherCanvas.svelte';
  import InspectorDrawer from './components/InspectorDrawer.svelte';
  import CommandPalette from './components/CommandPalette.svelte';
  import VisionModesDeck from './components/VisionModesDeck.svelte';
  import BountyModal from './components/BountyModal.svelte';
  import SettingsModal from './components/SettingsModal.svelte';
  import PromptGeneratorModal from './components/PromptGeneratorModal.svelte';
  import SurfaceScannerModal from './components/SurfaceScannerModal.svelte';
  import DocReaderDrawer from './components/DocReaderDrawer.svelte';
  import ProjectHubModal from './components/ProjectHubModal.svelte';
  import SynthesisHud from './components/SynthesisHud.svelte';
  import CanvasTooltip from './components/CanvasTooltip.svelte';
  import AiChatDrawer from './components/AiChatDrawer.svelte';
  import McpControlModal from './components/McpControlModal.svelte';
  import VisionModeHuds from './components/VisionModeHuds.svelte';
  import TasksModal from './components/TasksModal.svelte';
  import CreateFileModal from './components/CreateFileModal.svelte';
  import IgnoredCweModal from './components/IgnoredCweModal.svelte';
  import PluginsModal from './components/PluginsModal.svelte';
  import IdeView from './components/ide/IdeView.svelte';
  import { cockpitState } from './state/graphState.svelte';
  import { api } from './lib/api';
  import { DEMO_AETHER_GRAPH, DEMO_TASKS, DEMO_GIT_STATUS, DEMO_ACTIVE_AGENTS } from './data/demoGraph';
  import { onMount } from 'svelte';

  function handleGlobalKeydown(e: KeyboardEvent) {
    const target = e.target as HTMLElement | null;
    const tag = target?.tagName?.toLowerCase() || '';
    if (tag === 'input' || tag === 'textarea' || tag === 'select' || target?.isContentEditable) {
      return;
    }

    // Alt+1 (Graph: Code AST / Vault adaptatif), Alt+2 (IDE, alias Alt+3), Alt+V (bascule AST/Vault si projet mixte)
    if (e.altKey && !e.ctrlKey && !e.metaKey) {
      if (e.key === '1' || e.code === 'Digit1') {
        e.preventDefault();
        cockpitState.switchToMode('graph');
        return;
      }
      if (e.key === '2' || e.code === 'Digit2' || e.key === '3' || e.code === 'Digit3') {
        e.preventDefault();
        cockpitState.switchToMode('ide');
        return;
      }
      if (e.key.toLowerCase() === 'v' && cockpitState.isMixedProject) {
        e.preventDefault();
        cockpitState.switchToMode(cockpitState.lastGraphMode === 'vault-notes' ? 'code' : 'vault');
        return;
      }
    }

    // Ctrl+0 or Meta+0 (Zoom reset / Fit camera)
    if ((e.ctrlKey || e.metaKey) && (e.key === '0' || e.code === 'Digit0')) {
      e.preventDefault();
      cockpitState.requestCameraFit();
      return;
    }

    // Guard: ignore single-key hotkeys when Ctrl or Meta or Alt is pressed
    if (e.ctrlKey || e.metaKey || e.altKey) {
      return;
    }

    // Zoom in / out shortcuts (+, -, =, NumpadAdd, NumpadSubtract, 0)
    if (e.key === '+' || e.key === '=' || e.code === 'NumpadAdd') {
      e.preventDefault();
      if (cockpitState.engine) {
        cockpitState.engine.zoomIn();
      } else {
        const canvas = document.getElementById('aether-canvas');
        canvas?.dispatchEvent(new WheelEvent('wheel', { deltaY: -120, clientX: window.innerWidth / 2, clientY: window.innerHeight / 2 }));
      }
      return;
    }
    if (e.key === '-' || e.key === '_' || e.code === 'NumpadSubtract') {
      e.preventDefault();
      if (cockpitState.engine) {
        cockpitState.engine.zoomOut();
      } else {
        const canvas = document.getElementById('aether-canvas');
        canvas?.dispatchEvent(new WheelEvent('wheel', { deltaY: 120, clientX: window.innerWidth / 2, clientY: window.innerHeight / 2 }));
      }
      return;
    }
    if (e.key === '0' || e.code === 'Numpad0') {
      e.preventDefault();
      cockpitState.engine?.resetZoom();
      return;
    }

    const k = e.key.toLowerCase();
    switch (k) {
      case 'x':
        cockpitState.visionMode = cockpitState.visionMode === 'xray' ? 'standard' : 'xray';
        break;
      case 'd':
        cockpitState.visionMode = cockpitState.visionMode === 'deadcode' ? 'standard' : 'deadcode';
        break;
      case 'h':
        cockpitState.visionMode = cockpitState.visionMode === 'heatmap' ? 'standard' : 'heatmap';
        break;
      case 'v':
        cockpitState.visionMode = 'standard';
        break;
      case 'p':
        cockpitState.togglePhysicsPaused();
        break;
      case 'n':
        cockpitState.isCreateFileModalOpen = !cockpitState.isCreateFileModalOpen;
        break;
      case 's':
        cockpitState.isSettingsModalOpen = !cockpitState.isSettingsModalOpen;
        break;
      case 'c':
        cockpitState.isChatOpen = !cockpitState.isChatOpen;
        break;
      case '1':
        cockpitState.lodLevel = 1;
        cockpitState.activeLayout = 'Z-1';
        break;
      case '2':
        cockpitState.lodLevel = 2;
        cockpitState.activeLayout = 'Z-2';
        break;
      case '3':
        cockpitState.lodLevel = 3;
        cockpitState.activeLayout = 'Z-3';
        break;
      case '4':
        cockpitState.activeLayout = 'Z-4';
        break;
      case 'f':
        cockpitState.requestCameraFit();
        break;
      case 'b':
        cockpitState.isBountyModalOpen = !cockpitState.isBountyModalOpen;
        break;
      case 'g':
        cockpitState.isPluginsModalOpen = !cockpitState.isPluginsModalOpen;
        break;
      case 'u':
        cockpitState.isSurfaceScannerOpen = !cockpitState.isSurfaceScannerOpen;
        break;
      case 'm':
        cockpitState.toggleDocPanel();
        break;
      case 'i':
        cockpitState.toggleInspector();
        break;
    }
  }

  onMount(() => {
    let versionTimer: ReturnType<typeof setInterval> | null = null;
    const handleExternalViewMode = (ev: Event) => {
      const detail = (ev as CustomEvent<string>).detail;
      if (detail === 'code' || detail === 'vault' || detail === 'vault-notes' || detail === 'ide') {
        cockpitState.switchToMode(detail);
      }
    };
    window.addEventListener('aether:viewmode', handleExternalViewMode);

    (async () => {
      // Check if data was injected via window.__AETHERSCOPE_DATA__
      const dualInjected = (window as any).__AETHERSCOPE_DUAL_GRAPH__;
      if (dualInjected) {
        cockpitState.applyProjectStatus(dualInjected);
      }
      const injected = (window as any).__AETHERSCOPE_DATA__;
      if (injected) {
        cockpitState.setGraph(injected);
      } else {
        try {
          const timeoutPromise = new Promise<never>((_, reject) => setTimeout(() => reject(new Error('timeout')), 2000));
          const g = await Promise.race([api.getGraph(), timeoutPromise]);
          if (g && Array.isArray(g.nodes) && g.nodes.length > 0) {
            cockpitState.setGraph(g);
            cockpitState.liveConnected = true;
          } else {
            throw new Error('Empty graph');
          }
        } catch (e) {
          console.info('AetherScope: Live backend not detected. Booting interactive standalone demo mode (GitHub Pages).');
          cockpitState.isDemoMode = true;
          cockpitState.setGraph(DEMO_AETHER_GRAPH);
          cockpitState.tasks = DEMO_TASKS;
          cockpitState.gitStatus = DEMO_GIT_STATUS;
          cockpitState.activeAgents = DEMO_ACTIVE_AGENTS;
        }
      }

      // Sync saved CWE settings, tasks count, project status & initial Git status from backend if online
      try {
        const [verRes, tasksList, settingsRes, statusRes] = await Promise.allSettled([
          api.getGraphVersion(),
          api.getTasks(),
          api.getSettings(),
          api.getProjectStatus(),
        ]);
        if (verRes.status === 'fulfilled' && typeof verRes.value?.version === 'number') {
          cockpitState.graphVersion = verRes.value.version;
          if (typeof verRes.value?.fs_version === 'number') {
            cockpitState.fsVersion = verRes.value.fs_version;
          }
          cockpitState.liveConnected = true;
        }
        if (statusRes.status === 'fulfilled' && statusRes.value) {
          cockpitState.applyProjectStatus(statusRes.value);
        }
        if (tasksList.status === 'fulfilled') {
          cockpitState.tasks = tasksList.value;
        }
        if (settingsRes.status === 'fulfilled' && settingsRes.value) {
          const s = settingsRes.value;
          if (s.ui_settings && typeof s.ui_settings === 'object') {
            Object.assign(cockpitState.settings, s.ui_settings);
          }
          if (Array.isArray(s.ignored_cwes)) {
            cockpitState.settings.ignoredCwes = s.ignored_cwes;
          }
          if (Array.isArray(s.exclusions) && s.exclusions.length > 0) {
            cockpitState.settings.exclusions = s.exclusions;
          }
          if (Array.isArray(s.active_cve_rules)) {
            cockpitState.settings.activeCveRules = s.active_cve_rules;
          }
          if (typeof s.show_alerts === 'boolean') cockpitState.settings.showAlerts = s.show_alerts;
          if (typeof s.show_cwe_bubbles === 'boolean') cockpitState.settings.showCweBubbles = s.show_cwe_bubbles;
          if (typeof s.show_cwe_titles === 'boolean') cockpitState.settings.showCweTitles = s.show_cwe_titles;
          if (typeof s.show_folder_titles === 'boolean') {
            cockpitState.settings.showFolderTitles = s.show_folder_titles;
            cockpitState.settings.showFolderBadges = s.show_folder_titles;
          }
          if (typeof s.show_file_titles === 'boolean') cockpitState.settings.showFileTitles = s.show_file_titles;
          if (typeof s.low_memory_mode === 'boolean') cockpitState.settings.lowMemoryMode = s.low_memory_mode;
          cockpitState.saveLocalSettings(false);
          cockpitState.filterVersion += 1;
        }
        await cockpitState.fetchGitStatus().catch(() => {});
        await cockpitState.loadVisualPlugins(true).catch(() => {});
      } catch {
        // standalone offline mode — apply locally saved built-in WebGL theme
        cockpitState.applyVisualPluginPack(cockpitState.activeVisualPluginPack, false);
      }
    })();

    let isRefreshingGraph = false;
    let pendingGraphRefresh = false;
    let pendingProjectReload = false;

    function normProjectKey(p?: string | null): string {
      return String(p || '')
        .replace(/^\\\\\?\\/, '')
        .replace(/\\/g, '/')
        .replace(/\/+$/, '')
        .trim()
        .toLowerCase();
    }

    async function refreshGraphIncremental(forceFullProjectReload = false) {
      if (forceFullProjectReload) pendingProjectReload = true;
      if (isRefreshingGraph) {
        pendingGraphRefresh = true;
        return;
      }
      isRefreshingGraph = true;
      try {
        do {
          const prevKey = normProjectKey(cockpitState.graph.project_path);
          const reloadAll = pendingProjectReload;
          pendingGraphRefresh = false;
          pendingProjectReload = false;
          const updated = await api.getGraph();
          const nextKey = normProjectKey(updated?.project_path);
          const projectChanged = reloadAll || (Boolean(prevKey) && Boolean(nextKey) && prevKey !== nextKey);
          cockpitState.setGraph(updated, !projectChanged);
          if (projectChanged) {
            const [tasksRes, settingsRes] = await Promise.allSettled([
              api.getTasks(),
              api.getSettings(),
              cockpitState.syncProjectStatus(),
              cockpitState.fetchGitStatus(true),
              cockpitState.loadVisualPlugins(true),
            ]);
            if (tasksRes.status === 'fulfilled' && Array.isArray(tasksRes.value)) {
              cockpitState.tasks = tasksRes.value;
            }
            if (settingsRes.status === 'fulfilled' && settingsRes.value) {
              const s = settingsRes.value;
              if (Array.isArray(s.ignored_cwes)) cockpitState.settings.ignoredCwes = s.ignored_cwes;
              if (Array.isArray(s.exclusions) && s.exclusions.length > 0) cockpitState.settings.exclusions = s.exclusions;
              if (Array.isArray(s.active_cve_rules)) cockpitState.settings.activeCveRules = s.active_cve_rules;
              cockpitState.filterVersion += 1;
            }
          } else {
            await Promise.allSettled([
              cockpitState.syncProjectStatus(),
              cockpitState.fetchGitStatus(true),
            ]);
          }
        } while (pendingGraphRefresh);
      } finally {
        isRefreshingGraph = false;
      }
    }

    async function handleWatchVersionPayload(res: {
      version?: number;
      visual_version?: number;
      fs_version?: number;
      changed_files?: string[];
      kind?: string;
      project_path?: string;
    }) {
      cockpitState.liveConnected = true;
      if (cockpitState.isDemoMode) {
        cockpitState.isDemoMode = false;
      }

      if (Array.isArray(res?.changed_files) && res.changed_files.length > 0) {
        cockpitState.lastChangedFiles = res.changed_files;
      }

      const curKey = normProjectKey(cockpitState.graph.project_path);
      const evtKey = normProjectKey(res?.project_path);
      const projectSwitched =
        res?.kind === 'project_loaded' ||
        (Boolean(curKey) && Boolean(evtKey) && curKey !== evtKey);

      let fsChanged = false;
      if (typeof res?.fs_version === 'number') {
        if (cockpitState.fsVersion > 0 && res.fs_version !== cockpitState.fsVersion) {
          cockpitState.fsVersion = res.fs_version;
          cockpitState.lastExternalSyncTs = Date.now();
          fsChanged = true;
        } else if (cockpitState.fsVersion === 0) {
          cockpitState.fsVersion = res.fs_version;
        }
      }

      let graphChanged = false;
      if (typeof res?.version === 'number') {
        if ((cockpitState.graphVersion > 0 && res.version !== cockpitState.graphVersion) || projectSwitched) {
          cockpitState.graphVersion = res.version;
          graphChanged = true;
          if (!fsChanged) {
            cockpitState.fsVersion += 1;
            cockpitState.lastExternalSyncTs = Date.now();
          }
          await refreshGraphIncremental(projectSwitched);
        } else if (cockpitState.graphVersion === 0) {
          cockpitState.graphVersion = res.version;
        }
      } else if (projectSwitched) {
        graphChanged = true;
        await refreshGraphIncremental(true);
      }

      if (fsChanged && !graphChanged) {
        cockpitState.fetchGitStatus(true).catch(() => {});
      }

      // Live hot-reload of WebGL visual plugins (.aether/plugins/visuals/*.glsl / *.yaml)
      if (typeof res?.visual_version === 'number') {
        if (cockpitState.visualPluginsVersion > 0 && res.visual_version !== cockpitState.visualPluginsVersion) {
          cockpitState.visualPluginsVersion = res.visual_version;
          await cockpitState.loadVisualPlugins(false);
        } else if (cockpitState.visualPluginsVersion === 0) {
          cockpitState.visualPluginsVersion = res.visual_version;
        }
      }
    }

    // Real-time SSE push stream (/api/graph/events) for sub-150ms IDE & Graph reload
    let eventSource: EventSource | null = null;
    if (typeof EventSource !== 'undefined') {
      try {
        eventSource = new EventSource(api.getGraphEventsUrl());
        eventSource.onmessage = (ev) => {
          try {
            const payload = JSON.parse(ev.data);
            void handleWatchVersionPayload(payload);
          } catch {
            // ignore malformed event
          }
        };
        eventSource.onerror = () => {
          // Browser auto-reconnects EventSource; fallback poll below remains active
        };
      } catch {
        eventSource = null;
      }
    }

    // Fallback version check, Git diff, tasks & AI agent telemetry (polls every 2s)
    let tickCount = 0;
    let isPollingTick = false;
    versionTimer = setInterval(async () => {
      if (isPollingTick) return;
      tickCount++;
      if (cockpitState.isDemoMode && !cockpitState.liveConnected) {
        if (tickCount % 10 !== 0) return;
      }
      isPollingTick = true;
      try {
        try {
          const res = await api.getGraphVersion();
          await handleWatchVersionPayload(res);
        } catch {
          cockpitState.liveConnected = false;
        }

        // Continuous Git diff status poll
        cockpitState.fetchGitStatus().catch(() => {});

        // Continuous AI telemetry poll (only connected agents with ping < 5 min)
        try {
          const teleRes = await api.getTelemetry();
          if (teleRes) {
            cockpitState.recordAiTelemetry(teleRes.telemetry as any, teleRes.agents ?? [], teleRes.history);
          }
        } catch {
          cockpitState.pruneInactiveAgents();
        }

        // Periodic tasks poll (every 4s) — tasks stay in the Tasks board and do NOT fabricate fake live AI pings
        if (tickCount % 2 === 0) {
          try {
            const tasks = await api.getTasks();
            if (Array.isArray(tasks)) {
              const sig = tasks.map((t) => `${t.id}:${t.status}:${t.progress}:${t.updated_at || ''}`).join('|');
              const curSig = cockpitState.tasks.map((t) => `${t.id}:${t.status}:${t.progress}:${t.updated_at || ''}`).join('|');
              if (sig !== curSig) {
                cockpitState.tasks = tasks;
              }
            }
          } catch {
            // offline or quiet tasks
          }
        }
      } finally {
        isPollingTick = false;
      }
    }, 2000);

    return () => {
      if (eventSource) {
        eventSource.close();
        eventSource = null;
      }
      if (versionTimer) clearInterval(versionTimer);
      window.removeEventListener('aether:viewmode', handleExternalViewMode);
    };
  });
</script>

<svelte:window onkeydown={handleGlobalKeydown} />

<div class="w-full h-screen flex flex-col bg-[#07090e] text-slate-100 overflow-hidden font-sans">
  <HeaderDeck />
  <div class="relative flex-1 w-full min-h-0 overflow-hidden">
    <!-- WebGL Canvas & HUD Overlays (Resident in DOM, hidden via CSS in IDE mode) -->
    <div class="w-full h-full relative" class:hidden={cockpitState.viewMode === 'ide'}>
      <AetherCanvas />
      <CanvasTooltip />
      <VisionModesDeck />
      <VisionModeHuds />
      <SynthesisHud />
    </div>

    <!-- Dedicated Full-Screen IDE View (Retains dirty editor state across view switches) -->
    <div class="w-full h-full absolute inset-0 z-10" class:hidden={cockpitState.viewMode !== 'ide'}>
      <IdeView />
    </div>

    <InspectorDrawer />
    <CommandPalette />
    <BountyModal />
    <SettingsModal />
    <PromptGeneratorModal />
    <SurfaceScannerModal />
    <DocReaderDrawer />
    <ProjectHubModal />
    <AiChatDrawer />
    <McpControlModal />
    <TasksModal />
    <CreateFileModal />
    <IgnoredCweModal />
    <PluginsModal />

    {#if cockpitState.isScanningProject}
      <div class="fixed inset-0 z-50 bg-[#050811]/80 backdrop-blur-md flex items-center justify-center pointer-events-auto">
        <div class="w-96 max-w-[90vw] p-6 rounded-2xl bg-[#0c111d] border border-sky-500/40 shadow-[0_20px_60px_rgba(14,165,233,0.35)] flex flex-col items-center text-center gap-3">
          <div class="w-10 h-10 rounded-full border-2 border-sky-400 border-t-transparent animate-spin"></div>
          <div class="text-sm font-bold text-white">Analyse AST & Télémétrie SAST en cours...</div>
          <div class="text-[11px] font-mono text-sky-300 truncate max-w-full px-3 py-1 rounded bg-sky-500/10 border border-sky-500/25">
            {cockpitState.scanningTargetPath || cockpitState.graph.project_path || '.'}
          </div>
          <div class="w-full h-1.5 rounded-full bg-white/10 overflow-hidden">
            <div class="h-full w-2/3 bg-gradient-to-r from-sky-500 via-purple-400 to-emerald-400 animate-pulse rounded-full"></div>
          </div>
          <div class="text-[10px] font-mono text-slate-400">
            Extraction Tree-Sitter · Contrats EARS · CWE Top 25 · Enveloppes Cellulaires
          </div>
        </div>
      </div>
    {/if}
  </div>
</div>
