import type { AetherGraph, AffiliationEdge, SymbolBubble, TaskItem, CveAnomalyRecord, GitStatusResponse, GitFileChange, EditActivityKind } from '../types/graph';
import { playSpatialTone } from '../lib/sound';
import { api } from '../lib/api';
import { decodeCompactGraph } from '../lib/graphCodec';
import { BUILTIN_VISUAL_PLUGINS, type VisualPluginPack } from '../engine/visualPlugins';

const VISUAL_PLUGIN_STORAGE_KEY = 'aetherscope_active_visual_plugin_v1';
function loadSavedVisualPluginId(): string {
  try {
    return localStorage.getItem(VISUAL_PLUGIN_STORAGE_KEY) || 'obsidian-nebula';
  } catch {
    return 'obsidian-nebula';
  }
}

export function isLinesExceededAnomaly(a?: Partial<CveAnomalyRecord> | null): boolean {
  if (!a) return false;
  const rule = String(a.rule_id || '').toUpperCase();
  const cve = String(a.cve_id || a.cwe_class || '').toUpperCase();
  const msg = String(a.message || a.description || a.title || '').toUpperCase();
  const sev = String(a.severity || '').toUpperCase();
  // RULE_FORBIDDEN_* (CWE-1075 / ARCH-CONTRACT-VIOLATION) and BLAKE3_TAMPERED are real architecture/security violations, NOT budget warnings
  if (
    rule === 'RULE_FORBIDDEN_IMPORT' ||
    rule.startsWith('RULE_FORBIDDEN_') ||
    rule.includes('FORBIDDEN_') ||
    rule === 'BLAKE3_TAMPERED' ||
    cve.includes('ARCH-CONTRACT-VIOLATION') ||
    cve.includes('BLAKE3-INTEGRITY')
  ) {
    return false;
  }
  return (
    rule === 'RULE_MAX_LINES' ||
    rule === 'RULE_MAX_FILES' ||
    rule.includes('MAX_LINES') ||
    rule.includes('MAX_FILES') ||
    rule.includes('LINE_LIMIT') ||
    rule.includes('LINE_BUDGET') ||
    cve.includes('ARCH-BUDGET') ||
    cve.includes('CONTRACT-BUDGET') ||
    cve.includes('CONTRACT / ARCH-BUDGET') ||
    cve === 'CONTRACT_BUDGET' ||
    msg.includes('RULE_MAX_LINES') ||
    msg.includes('RULE_MAX_FILES') ||
    msg.includes('MAXIMUM LINE LIMIT') ||
    msg.includes('MAXIMUM FILE LIMIT') ||
    msg.includes('EXCEEDS CONTRACT MAXIMUM LINE') ||
    msg.includes('EXCEEDS CONTRACT MAXIMUM FILE') ||
    msg.includes('BUDGET DE LIGNES') ||
    msg.includes('BUDGET LIGNES') ||
    msg.includes('BUDGET FICHIERS') ||
    (sev === 'WARNING' &&
      (rule.includes('LINE') ||
        cve.includes('BUDGET') ||
        msg.includes('LINE LIMIT') ||
        msg.includes('BUDGET')))
  );
}

/**
 * Formats a verbose CWE/AETHER rule identifier into a concise, crisp graph pill code.
 * Examples:
 * - "CWE-88 / POSIX-ARGUMENT-INJECTION-RCE" -> "CWE-88"
 * - "AETHER-PATH-008 / PATH-JOIN-ABSOLUTE-OVERWRITE" -> "PATH-008"
 * - "CWE-353 / BLAKE3-INTEGRITY" -> "CWE-353"
 * - "CVE-RUST-ASYNC-MUTEX" -> "ASYNC-MUTEX"
 */
export function formatCweShortId(cveId?: string | null, ruleId?: string | null): string {
  const rawCve = String(cveId || '').trim();
  const rawRule = String(ruleId || '').trim();
  const combined = `${rawCve} ${rawRule}`;

  const cweMatch = combined.match(/\bCWE-\d+\b/i);
  if (cweMatch) return cweMatch[0].toUpperCase();

  const aetherMatch = combined.match(/\bAETHER-([A-Z]+-\d+)\b/i);
  if (aetherMatch) return aetherMatch[1].toUpperCase();

  const base = (rawCve && rawCve.toUpperCase() !== 'CWE-SAST' && rawCve.toUpperCase() !== 'CWE')
    ? rawCve.split(/\s*\/\s*/)[0].trim()
    : rawRule;

  if (!base || base.toUpperCase() === 'SAST-VIOLATION' || base.toUpperCase() === 'CWE-SAST') {
    return 'SAST';
  }
  const cleaned = base
    .replace(/^AETHER-(?:RUST|PHP|JS|PY|CS|ZIG|WEB3|L1)-/i, '')
    .replace(/^(?:CVE|PLUGIN)-(?:RUST|PHP|JS|PY|CS|ZIG|INJ|NET|DB|WEB3|L1|CPP)-/i, '')
    .replace(/^RULE_/i, '');
  return cleaned.length > 14 ? cleaned.slice(0, 13) + '…' : cleaned;
}

export function getNodeAlertKind(
  n?: SymbolBubble | null,
  isIgnored?: (ruleId?: string, cveId?: string) => boolean
): 'security' | 'lines_exceeded' | 'none' {
  if (!n) return 'none';
  const rawList = [
    ...(n.anomalies || []),
    ...(n.violations || []),
    ...(n.metadata?.cve_anomalies || []),
  ];
  const list = isIgnored
    ? rawList.filter((a) => !isIgnored(a.rule_id, a.cve_id))
    : rawList;
  const strViolations = n.metadata?.violations || [];

  let hasLines = false;
  let hasRealSecurity = false;

  for (const a of list) {
    if (isLinesExceededAnomaly(a)) {
      hasLines = true;
    } else {
      hasRealSecurity = true;
      break;
    }
  }

  if (!hasRealSecurity && rawList.length === 0) {
    for (const v of strViolations) {
      const up = String(v || '').toUpperCase();
      if (
        !up.includes('RULE_FORBIDDEN_') &&
        !up.includes('BLAKE3_TAMPERED') &&
        (up.includes('RULE_MAX_LINES') ||
          up.includes('RULE_MAX_FILES') ||
          up.includes('ARCH-BUDGET-EXCEEDED') ||
          up.includes('MAXIMUM LINE LIMIT') ||
          up.includes('MAXIMUM FILE LIMIT') ||
          up.includes('BUDGET LIGNES') ||
          up.includes('BUDGET FICHIERS') ||
          up.includes('EXCEEDS CONTRACT MAXIMUM LINE') ||
          up.includes('EXCEEDS CONTRACT MAXIMUM FILE'))
      ) {
        hasLines = true;
      } else {
        hasRealSecurity = true;
        break;
      }
    }
  }

  if (hasRealSecurity) return 'security';

  const maxLimit = n.metadata?.max_lines_limit;
  const currentLoc = n.loc || n.metadata?.lines || 0;
  if (maxLimit && maxLimit > 0 && currentLoc > maxLimit) {
    hasLines = true;
  }

  if (hasLines) return 'lines_exceeded';

  if (n.has_security_violation && rawList.length === 0) {
    return 'security';
  }

  return 'none';
}

function isTextOrDocFile(path?: string, layer?: string, kind?: string): boolean {
  const l = String(layer || '').toLowerCase();
  const k = String(kind || '').toLowerCase();
  if (l === 'docs' || k === 'note' || k === 'doc' || k === 'markdown') return true;
  const p = String(path || '').toLowerCase().trim();
  return (
    p.endsWith('.md') ||
    p.endsWith('.txt') ||
    p.endsWith('.rst') ||
    p.endsWith('.adoc') ||
    p.endsWith('.toml') ||
    p.endsWith('.json') ||
    p.endsWith('.yaml') ||
    p.endsWith('.yml') ||
    p.endsWith('.ears') ||
    p.endsWith('.ini') ||
    p.endsWith('.env')
  );
}

/**
 * Agrège un chemin de dossier en module architectural haut niveau (ex. "src/Core", "classes/order").
 * Évite d'exploser en milliers de micro-cellules pour chaque sous-sous-dossier dans les gros projets.
 */
export function getArchitecturalModule(folderPath?: string): string {
  if (!folderPath || folderPath === 'root') return 'root';
  const clean = folderPath.replace(/\\/g, '/').replace(/^\.\//, '').trim();
  const parts = clean.split('/').filter(Boolean);
  if (parts.length <= 1) return clean;
  return parts.slice(0, 2).join('/');
}

interface CockpitSettings {
  maxLabelLength: number;
  hideBubbleLabelsOver20: boolean;
  clusterLabelThreshold: number;
  lazyReadmes: boolean;
  fpsLimit: '60' | '120' | 'unlimited';
  soundEnabled: boolean;
  showFolderBadges: boolean;
  showFolderMembranes: boolean;
  aiAutoCam: boolean;
  aiTrail: boolean;
  showAiLines: boolean;
  showAiNames: boolean;
  aiCustomPrompt: string;
  exclusions: string[];
  activeCveRules: string[];
  ignoredCwes: string[];
  mcpBinaryPath: string;
  showAlerts: boolean;
  showCweBubbles: boolean;
  showCweTitles: boolean;
  showFolderTitles: boolean;
  showFileTitles: boolean;
  lowMemoryMode: boolean;
  editorAutoSave: boolean;
}

const AI_INACTIVITY_TIMEOUT_MS = 5 * 60 * 1000; // 300,000 ms (5 minutes)

const EMPTY_METHODS: any[] = Object.freeze([]) as unknown as any[];
const EMPTY_ATTRIBUTES: any[] = Object.freeze([]) as unknown as any[];
const EMPTY_ANOMALIES: any[] = Object.freeze([]) as unknown as any[];

const DEFAULT_SETTINGS: CockpitSettings = {
  maxLabelLength: 18,
  hideBubbleLabelsOver20: true,
  clusterLabelThreshold: 20,
  lazyReadmes: true,
  fpsLimit: '120',
  soundEnabled: true,
  showFolderBadges: true,
  showFolderMembranes: true,
  aiAutoCam: true,
  aiTrail: true,
  showAiLines: true,
  showAiNames: true,
  aiCustomPrompt: '',
  exclusions: ['vendor', 'var', 'cache', 'tests', '*.spec.*', '*.test.*'],
  activeCveRules: [],
  ignoredCwes: [],
  mcpBinaryPath: 'aetherscope-mcp.exe',
  showAlerts: true,
  showCweBubbles: true,
  showCweTitles: true,
  showFolderTitles: true,
  showFileTitles: true,
  lowMemoryMode: false,
  editorAutoSave: false,
};

function loadSavedSettings(): CockpitSettings {
  try {
    const raw = typeof localStorage !== 'undefined' ? localStorage.getItem('aetherscope_settings') : null;
    if (raw) {
      return { ...DEFAULT_SETTINGS, ...JSON.parse(raw) };
    }
  } catch {
    // ignore invalid localStorage
  }
  return { ...DEFAULT_SETTINGS };
}

function loadSavedRadar(): boolean {
  try {
    if (typeof localStorage !== 'undefined') {
      const val = localStorage.getItem('aetherscope_show_radar');
      if (val !== null) return val === 'true';
    }
  } catch {
    // ignore localStorage errors
  }
  return true;
}

interface SavedAiCache {
  activeAgents: {
    agentId: string;
    agentName: string;
    color: string;
    target: string;
    action: string;
    details: string;
    timestamp: number;
    nodeId?: string;
    prevX?: number;
    prevY?: number;
    targetX?: number;
    targetY?: number;
    moveStartTs?: number;
  }[];
  agentTrails: Record<string, {
    target: string;
    action: string;
    details: string;
    timestamp: number;
    nodeId?: string;
    x?: number;
    y?: number;
  }[]>;
  aiTrail: {
    target: string;
    action: string;
    details: string;
    timestamp: number;
    nodeId?: string;
    agentName?: string;
    color?: string;
    x?: number;
    y?: number;
  }[];
}

function isFreshAgentTimestamp(ts?: number): boolean {
  if (typeof ts !== 'number' || ts <= 0) return false;
  const normMs = ts < 1e11 ? ts * 1000 : ts;
  return Date.now() - normMs < AI_INACTIVITY_TIMEOUT_MS;
}

function loadSavedAiCache(): SavedAiCache {
  try {
    if (typeof localStorage !== 'undefined') {
      const raw = localStorage.getItem('aetherscope_ai_cache');
      if (raw) {
        const parsed = JSON.parse(raw);
        const freshAgents = Array.isArray(parsed.activeAgents)
          ? parsed.activeAgents.filter((ag: any) => isFreshAgentTimestamp(ag?.timestamp))
          : [];
        return {
          activeAgents: freshAgents,
          agentTrails: parsed.agentTrails && typeof parsed.agentTrails === 'object' ? parsed.agentTrails : {},
          aiTrail: Array.isArray(parsed.aiTrail) ? parsed.aiTrail : [],
        };
      }
    }
  } catch {
    // ignore
  }
  return { activeAgents: [], agentTrails: {}, aiTrail: [] };
}

const INITIAL_AI_CACHE = loadSavedAiCache();

export function normalizeEdgeRelation(raw?: string): string {
  const r = String(raw || 'calls').toLowerCase().trim();
  if (r === 'realtime_ws' || r === 'realtimews') return 'realtime';
  if (r === 'security_violation' || r === 'security_violates' || r === 'violation') return 'violates';
  return r;
}

export class CockpitState {
  graph = $state.raw<AetherGraph>({
    project_name: 'AetherScope',
    nodes: [],
    edges: [],
    clusters: {},
    anomalies_count: 0,
    critical_count: 0,
  });

  activeSymbol = $state.raw<SymbolBubble | null>(null);
  hoveredSymbol = $state.raw<SymbolBubble | null>(null);
  hoverScreenPos = $state<{ x: number; y: number }>({ x: 0, y: 0 });
  selectedFolder = $state<string | null>(null);
  activeTab = $state<'debrief' | 'uml' | 'relations' | 'cve' | 'tasks'>('debrief');
  lodLevel = $state<1 | 2 | 3>(1);
  activeLayout = $state<'Z-1' | 'Z-2' | 'Z-3' | 'Z-4'>('Z-2');
  visionMode = $state<'standard' | 'xray' | 'heatmap' | 'deadcode'>('standard');
  viewMode = $state<'code' | 'vault-notes' | 'ide'>('code');
  projectType = $state<'PureCode' | 'PureObsidianVault' | 'Mixed'>('PureCode');
  supportedViews = $state<string[]>(['code']);
  lastGraphMode = $state<'code' | 'vault-notes'>('code');
  ideActiveFile = $state<string | null>(null);
  ideTargetLine = $state<number | null>(null);
  ideCursorPosition = $state<{ line: number; ch: number } | null>(null);
  ideOpenFiles = $state<string[]>([]);
  ideTargetTick = $state<number>(0);
  ideZenMode = $state<boolean>(false);
  docMode = $state<'library' | 'folder' | 'symbol' | 'system'>('library');
  docSelectedPath = $state<string | null>(null);
  searchQuery = $state('');
  tasks = $state<TaskItem[]>([]);
  settings = $state<CockpitSettings>(loadSavedSettings());
  cveCatalogue = $state.raw<any[]>([]);
  fitRequestTick = $state(0);
  focusTargetId = $state<string | null>(null);
  focusRequestTick = $state(0);
  disabledLayers = $state<Record<string, boolean>>({});
  disabledRelations = $state<Record<string, boolean>>({});
  disabledModules = $state<Record<string, boolean>>({});
  pipelineHighlight = $state(false);
  filterVersion = $state(0);

  // Modals & Panels Visibility
  isInspectorOpen = $state(false);
  isDocPanelOpen = $state(false);
  isSynthesisOpen = $state(false);
  isCommandPaletteOpen = $state(false);
  isHubModalOpen = $state(false);
  hubModalTab = $state<'create' | 'manage'>('create');
  openProjectHub(tab: 'create' | 'manage' = 'create') {
    this.hubModalTab = tab;
    this.isHubModalOpen = true;
  }
  isBountyModalOpen = $state(false);
  isGameServersModalOpen = $state(false);
  isSettingsModalOpen = $state(false);
  isPromptModalOpen = $state(false);
  promptModalTab = $state<'context' | 'master' | 'sysprompt' | 'mcp'>('context');
  isSurfaceScannerOpen = $state(false);
  isTasksModalOpen = $state(false);
  isCreateFileModalOpen = $state(false);
  pendingImportFile = $state<{ fileName: string; content: string } | null>(null);
  pendingCreateFolder = $state<string | null>(null);
  isIgnoredCweModalOpen = $state(false);
  isPluginsModalOpen = $state(false);
  pluginsModalTab = $state<'plugins' | 'create' | 'taint' | 'playground' | 'semgrep' | 'visuals'>('plugins');
  openPluginsModal(tab: 'plugins' | 'create' | 'taint' | 'playground' | 'semgrep' | 'visuals' = 'plugins') {
    this.pluginsModalTab = tab;
    this.isPluginsModalOpen = true;
  }

  // WebGL 2 Visual Plugins State (M1 + M2)
  activeVisualPluginId = $state<string>(loadSavedVisualPluginId());
  customVisualPlugins = $state<VisualPluginPack[]>([]);
  visualPluginsVersion = $state<number>(0);
  visualPluginError = $state<string | null>(null);

  get allVisualPlugins(): VisualPluginPack[] {
    const customIds = new Set(this.customVisualPlugins.map((p) => p.id));
    const merged: VisualPluginPack[] = BUILTIN_VISUAL_PLUGINS.filter((b) => !customIds.has(b.id));
    for (const c of this.customVisualPlugins) {
      merged.push(c);
    }
    return merged;
  }

  get activeVisualPluginPack(): VisualPluginPack {
    return (
      this.allVisualPlugins.find((p) => p.id === this.activeVisualPluginId) ||
      BUILTIN_VISUAL_PLUGINS[0]
    );
  }

  applyVisualPluginPack(pack: VisualPluginPack | null, persist = true): { ok: boolean; error?: string } {
    const target = pack || BUILTIN_VISUAL_PLUGINS[0];
    this.visualPluginError = null;
    if (this.engine && typeof this.engine.applyVisualPlugin === 'function') {
      const res = this.engine.applyVisualPlugin(target);
      if (!res.ok) {
        this.visualPluginError = res.error || 'Erreur de compilation WebGL';
        return res;
      }
    }
    this.activeVisualPluginId = target.id;
    if (persist) {
      try {
        localStorage.setItem(VISUAL_PLUGIN_STORAGE_KEY, target.id);
      } catch {
        // ignore storage errors
      }
      if (this.liveConnected) {
        api.activateVisualPlugin(target.id).then((r) => {
          if (typeof r?.visual_version === 'number') {
            this.visualPluginsVersion = r.visual_version;
          }
        }).catch(() => {});
      }
    }
    return { ok: true };
  }

  selectVisualPlugin(id: string, persist = true): { ok: boolean; error?: string } {
    const found = this.allVisualPlugins.find((p) => p.id === id) || BUILTIN_VISUAL_PLUGINS[0];
    return this.applyVisualPluginPack(found, persist);
  }

  async loadVisualPlugins(applyServerActive = false): Promise<void> {
    try {
      const inv = await api.getVisualPlugins();
      if (inv && Array.isArray(inv.plugins)) {
        this.customVisualPlugins = inv.plugins;
        if (typeof inv.visual_version === 'number') {
          this.visualPluginsVersion = inv.visual_version;
        }
        const targetId =
          applyServerActive && inv.active_visual_plugin
            ? inv.active_visual_plugin
            : this.activeVisualPluginId;
        const found = this.allVisualPlugins.find((p) => p.id === targetId) || BUILTIN_VISUAL_PLUGINS[0];
        this.applyVisualPluginPack(found, false);
      }
    } catch {
      // Standalone offline demo: check embedded project visual plugins before falling back to built-in packs
      const embedded =
        typeof window !== 'undefined' ? (window as any).__AETHERSCOPE_VISUAL_PLUGINS__ : null;
      if (embedded && Array.isArray(embedded.plugins) && embedded.plugins.length > 0) {
        this.customVisualPlugins = embedded.plugins;
        if (typeof embedded.visual_version === 'number') {
          this.visualPluginsVersion = embedded.visual_version;
        }
        const savedId = typeof localStorage !== 'undefined' ? localStorage.getItem('aether_visual_plugin_id') : null;
        const preferredId =
          savedId && this.allVisualPlugins.some((p) => p.id === savedId)
            ? savedId
            : embedded.active_visual_plugin || this.activeVisualPluginId;
        const found = this.allVisualPlugins.find((p) => p.id === preferredId) || BUILTIN_VISUAL_PLUGINS[0];
        this.applyVisualPluginPack(found, false);
        return;
      }
      this.applyVisualPluginPack(this.activeVisualPluginPack, false);
    }
  }

  isChatOpen = $state(false);
  isMcpModalOpen = $state(false);
  showRadar = $state(loadSavedRadar());
  physicsPaused = $state(false);
  snapshotRequestTick = $state(0);
  graphVersion = $state(0);
  fsVersion = $state(0);
  lastChangedFiles = $state<string[]>([]);
  lastExternalSyncTs = $state(0);
  liveConnected = $state(false);
  isDemoMode = $state(false);
  isVaultEnabled = $state<boolean>(false);

  get hasCodeView(): boolean {
    return this.projectType === 'PureCode' || this.projectType === 'Mixed';
  }

  get hasVaultView(): boolean {
    return this.projectType === 'PureObsidianVault' || this.projectType === 'Mixed';
  }

  get isMixedProject(): boolean {
    return this.projectType === 'Mixed';
  }

  get isGraphView(): boolean {
    return this.viewMode !== 'ide';
  }
  bountyOutOfScopePatterns = $state<string[]>([]);
  isScanningProject = $state(false);
  scanningTargetPath = $state('');
  gitStatus = $state<GitStatusResponse | null>(null);
  folderEdits = $state<Record<string, { kind: EditActivityKind; count: number; lastTs: number; label: string }>>({});
  private lastGitSignature = '';
  private prevGitFileStates = new Map<string, string>();
  private knownTrackedFolders = new Set<string>();
  nodeById = new Map<string, SymbolBubble>();
  engine: any = null;

  getNodeById(id: string | null | undefined): SymbolBubble | undefined {
    if (!id) return undefined;
    return this.nodeById.get(id);
  }

  // Live Multi-Agent AI Swarm, MCP & Copilot Telemetry
  activeAgents = $state<{
    agentId: string;
    agentName: string;
    color: string;
    target: string;
    action: string;
    details: string;
    timestamp: number;
    nodeId?: string;
    prevX?: number;
    prevY?: number;
    targetX?: number;
    targetY?: number;
    moveStartTs?: number;
  }[]>(INITIAL_AI_CACHE.activeAgents);
  agentTrails = $state<Record<string, {
    target: string;
    action: string;
    details: string;
    timestamp: number;
    nodeId?: string;
    x?: number;
    y?: number;
  }[]>>(INITIAL_AI_CACHE.agentTrails);
  aiTelemetry = $state<{
    target: string;
    action: string;
    details: string;
    timestamp: number;
    nodeId?: string;
    agentName?: string;
    agentId?: string;
    color?: string;
  } | null>(null);
  aiTrail = $state<{
    target: string;
    action: string;
    details: string;
    timestamp: number;
    nodeId?: string;
    agentName?: string;
    color?: string;
    x?: number;
    y?: number;
  }[]>(INITIAL_AI_CACHE.aiTrail);
  aiChatMessages = $state<{
    id: string;
    sender: string;
    text: string;
    target_symbol?: string | null;
    timestamp: number;
    agent_id?: string | null;
    agent_name?: string | null;
    recipient?: string | null;
    color?: string | null;
  }[]>([]);
  aiAgentStatus = $state<'ready' | 'thinking' | 'idle'>('ready');
  mcpConnected = $state(true);
  lastTelemetryTs = $state(0);
  private lastTelemetrySig = '';

  saveLocalAiCache() {
    try {
      if (typeof localStorage !== 'undefined') {
        localStorage.setItem(
          'aetherscope_ai_cache',
          JSON.stringify({
            activeAgents: this.activeAgents,
            agentTrails: this.agentTrails,
            aiTrail: this.aiTrail,
          })
        );
      }
    } catch {
      // ignore
    }
  }

  resolveAgentColor(agentId?: string, customColor?: string, agentName?: string, indexOffset = 0): string {
    if (customColor && customColor.trim()) return customColor.trim();
    const palette = [
      '#38bdf8', // Cyan (Sky)
      '#f97316', // Orange (Fire)
      '#c084fc', // Purple (Cosmic)
      '#34d399', // Emerald (Bio)
      '#f43f5e', // Rose (Neon)
      '#eab308', // Amber (Solar)
      '#a855f7', // Violet
      '#06b6d4', // Bright Turquoise
      '#ec4899', // Hot Pink
      '#84cc16', // Toxic Lime
      '#6366f1', // Indigo
      '#14b8a6', // Teal
      '#fb923c', // Tangerine
      '#e879f9', // Fuchsia
      '#10b981', // Green
      '#3b82f6', // Electric Blue
    ];
    const key = (agentId || agentName || 'primary-agent').trim().toLowerCase();
    let hash = 0;
    for (let i = 0; i < key.length; i++) {
      hash = (hash * 31 + key.charCodeAt(i)) >>> 0;
    }
    return palette[(hash + indexOffset) % palette.length];
  }

  resolveTargetNode(target: string): SymbolBubble | undefined {
    if (!target) return undefined;
    let clean = target.trim();
    clean = clean.replace(/^(?:file|note|symbol)::+/i, '');
    clean = clean.replace(/:\d+(?::\d+)?$/, '');
    clean = clean.replace(/\\/g, '/').trim();
    if (!clean) return undefined;

    // Fast O(1) direct ID hit
    const fastHit = this.nodeById.get(clean);
    if (fastHit) return fastHit;

    const tLower = clean.toLowerCase();
    const baseNameLower = tLower.split('/').pop() || tLower;

    // 1. Exact ID or name match
    let hit = this.graph.nodes.find(
      (n) => n.id.toLowerCase() === tLower || n.name.toLowerCase() === tLower
    );
    if (hit) return hit;

    // 2. Exact match on basename
    hit = this.graph.nodes.find(
      (n) => n.name.toLowerCase() === baseNameLower
    );
    if (hit) return hit;

    // 2b. Exact or partial match with :: converted to / or _
    const slashClean = clean.replace(/::/g, '/').toLowerCase();
    hit = this.graph.nodes.find((n) => {
      const np = (n.file_path || '').replace(/\\/g, '/').toLowerCase();
      return np === slashClean || np.endsWith('/' + slashClean) || np.includes(slashClean) || slashClean.includes(np);
    });
    if (hit) return hit;

    // 3. File path ends with or equals
    hit = this.graph.nodes.find((n) => {
      const np = (n.file_path || '').replace(/\\/g, '/').toLowerCase();
      return np === tLower || np.endsWith('/' + tLower) || np.endsWith(tLower);
    });
    if (hit) return hit;

    // 4. File path contains
    hit = this.graph.nodes.find((n) => {
      const np = (n.file_path || '').replace(/\\/g, '/').toLowerCase();
      return np.includes(tLower) || (baseNameLower.length > 2 && np.includes(baseNameLower));
    });
    if (hit) return hit;

    // 5. Folder match
    hit = this.graph.nodes.find((n) => {
      const f = (n.folder || '').replace(/\\/g, '/').toLowerCase();
      return f === tLower || f.endsWith('/' + tLower) || tLower.includes(f);
    });
    return hit;
  }

  syncTelemetryCoordinates() {
    let changed = false;
    for (const ag of this.activeAgents) {
      const hit = this.resolveTargetNode(ag.target);
      if (hit) {
        ag.nodeId = hit.id;
        if (ag.targetX !== hit.x || ag.targetY !== hit.y) {
          ag.prevX = ag.targetX ?? hit.x;
          ag.prevY = ag.targetY ?? hit.y;
          ag.targetX = hit.x;
          ag.targetY = hit.y;
          ag.moveStartTs = typeof performance !== 'undefined' ? performance.now() : Date.now();
          changed = true;
        }
      }
    }
    for (const trail of Object.values(this.agentTrails)) {
      for (const p of trail) {
        const hit = this.resolveTargetNode(p.target);
        if (hit && (p.x !== hit.x || p.y !== hit.y || p.nodeId !== hit.id)) {
          p.nodeId = hit.id;
          p.x = hit.x;
          p.y = hit.y;
          changed = true;
        }
      }
    }
    for (const p of this.aiTrail) {
      const hit = this.resolveTargetNode(p.target);
      if (hit && (p.x !== hit.x || p.y !== hit.y || p.nodeId !== hit.id)) {
        p.nodeId = hit.id;
        p.x = hit.x;
        p.y = hit.y;
        changed = true;
      }
    }
    if (changed) {
      this.saveLocalAiCache();
    }
  }

  pruneInactiveAgents() {
    const fresh = this.activeAgents.filter((ag) => !this.isAgentInactive(ag));
    if (fresh.length !== this.activeAgents.length) {
      this.activeAgents = fresh;
      if (this.aiTelemetry && this.isAgentInactive(this.aiTelemetry)) {
        const head = fresh[0];
        this.aiTelemetry = head
          ? {
              target: head.target,
              action: head.action,
              details: head.details,
              timestamp: head.timestamp,
              nodeId: head.nodeId,
              agentName: head.agentName,
              agentId: head.agentId,
              color: head.color,
            }
          : null;
      }
      this.saveLocalAiCache();
    }
  }

  recordAiTelemetry(
    ev: { target: string; action: string; details: string; timestamp: number; agent_id?: string; agent_name?: string; color?: string } | null | undefined,
    agentsList?: { target: string; action: string; details: string; timestamp: number; agent_id?: string; agent_name?: string; color?: string }[],
    historyList?: { target: string; action: string; details: string; timestamp: number; agent_id?: string; agent_name?: string; color?: string }[]
  ) {
    const hasAuthoritativeAgentsList = Array.isArray(agentsList);
    const incoming = hasAuthoritativeAgentsList
      ? agentsList
      : ev?.target
        ? [ev]
        : [];
    if (incoming.length === 0 && (!historyList || historyList.length === 0)) {
      this.lastTelemetrySig = '';
      if (hasAuthoritativeAgentsList) {
        if (this.activeAgents.length > 0 || this.aiTelemetry !== null) {
          this.activeAgents = [];
          this.aiTelemetry = null;
          this.saveLocalAiCache();
        }
      } else {
        this.pruneInactiveAgents();
      }
      return;
    }

    const headHist = historyList && historyList.length > 0 ? historyList[0] : null;
    const sig = `${incoming.map((a) => `${a.agent_id || a.agent_name || ''}:${a.target}:${a.action}:${a.timestamp}`).join('|')}#${historyList?.length || 0}:${headHist?.timestamp || 0}:${headHist?.target || ''}`;
    if (hasAuthoritativeAgentsList && sig === this.lastTelemetrySig) {
      this.pruneInactiveAgents();
      return;
    }
    this.lastTelemetrySig = sig;

    let anyNew = false;
    let latestAutoFocusId: string | null = null;
    const nextTrails = { ...this.agentTrails };
    const mergedGlobalTrail = [...this.aiTrail];

    // Keep only still-connected agents (last ping < 5 minutes)
    const activeMap = new Map<string, (typeof this.activeAgents)[0]>();
    if (!hasAuthoritativeAgentsList) {
      for (const ag of this.activeAgents) {
        if (!this.isAgentInactive(ag)) {
          activeMap.set(ag.agentId, ag);
        }
      }
    }

    // Reconstruct history if provided from backend cache
    if (historyList && historyList.length > 0) {
      const chronological = [...historyList].sort((a, b) => a.timestamp - b.timestamp);
      for (const hist of chronological) {
        if (!hist?.target) continue;
        const normTs = hist.timestamp < 1e11 ? hist.timestamp * 1000 : hist.timestamp;
        const aid = hist.agent_id || hist.agent_name || 'primary-agent';
        const aname = hist.agent_name || aid;
        const color = this.resolveAgentColor(aid, hist.color, aname);
        const hit = this.resolveTargetNode(hist.target);

        const curAgentTrail = nextTrails[aid] || [];
        if (!curAgentTrail.some((p) => Math.abs(p.timestamp - normTs) <= 1000 && p.target === hist.target)) {
          nextTrails[aid] = [
            ...curAgentTrail,
            {
              target: hist.target,
              action: hist.action || 'Inspection',
              details: hist.details || '',
              timestamp: normTs,
              nodeId: hit?.id,
              x: hit?.x,
              y: hit?.y,
            },
          ].slice(-32);
        }

        if (!mergedGlobalTrail.some((p) => Math.abs(p.timestamp - normTs) <= 1000 && p.target === hist.target && p.agentName === aname)) {
          mergedGlobalTrail.push({
            target: hist.target,
            action: hist.action || 'Inspection',
            details: hist.details || '',
            timestamp: normTs,
            nodeId: hit?.id,
            agentName: aname,
            color,
            x: hit?.x,
            y: hit?.y,
          });
        }
      }
    }

    for (const item of incoming) {
      if (!item?.target) continue;
      const normTs = item.timestamp < 1e11 ? item.timestamp * 1000 : item.timestamp;
      if (!isFreshAgentTimestamp(normTs)) continue;
      const agentId = item.agent_id || item.agent_name || (
        item.action?.toLowerCase().includes('claude') ? 'claude-mcp'
          : item.action?.toLowerCase().includes('gemini') ? 'gemini-mcp'
            : item.action?.toLowerCase().includes('cursor') ? 'cursor-mcp'
              : 'primary-agent'
      );
      const agentName = item.agent_name || agentId;
      const color = this.resolveAgentColor(agentId, item.color, agentName);
      const hit = this.resolveTargetNode(item.target);

      const existingActive = activeMap.get(agentId) || this.activeAgents.find((a) => a.agentId === agentId);
      let prevX = existingActive?.targetX;
      let prevY = existingActive?.targetY;
      let targetX = hit?.x;
      let targetY = hit?.y;
      let moveStartTs = (prevX !== undefined && targetX !== undefined && (prevX !== targetX || prevY !== targetY))
        ? (typeof performance !== 'undefined' ? performance.now() : Date.now())
        : existingActive?.moveStartTs;

      activeMap.set(agentId, {
        agentId,
        agentName,
        color,
        target: item.target,
        action: item.action || 'Inspection',
        details: item.details || '',
        timestamp: normTs,
        nodeId: hit?.id,
        prevX,
        prevY,
        targetX,
        targetY,
        moveStartTs,
      });

      const prevAgentTrail = nextTrails[agentId] || [];
      if (!prevAgentTrail.some((p) => Math.abs(p.timestamp - normTs) <= 1000 && p.target === item.target)) {
        anyNew = true;
        if (hit && incoming.length === 1) {
          latestAutoFocusId = hit.id;
        }
        nextTrails[agentId] = [
          ...prevAgentTrail,
          {
            target: item.target,
            action: item.action || 'Inspection',
            details: item.details || '',
            timestamp: normTs,
            nodeId: hit?.id,
            x: hit?.x,
            y: hit?.y,
          },
        ].slice(-32);

        if (!mergedGlobalTrail.some((p) => Math.abs(p.timestamp - normTs) <= 1000 && p.target === item.target && p.agentName === agentName)) {
          mergedGlobalTrail.push({
            target: item.target,
            action: item.action || 'Inspection',
            details: item.details || '',
            timestamp: normTs,
            nodeId: hit?.id,
            agentName,
            color,
            x: hit?.x,
            y: hit?.y,
          });
        }
      }
    }

    const sortedActive = Array.from(activeMap.values())
      .filter((ag) => !this.isAgentInactive(ag))
      .sort((a, b) => b.timestamp - a.timestamp);
    // Cap active agents to prevent unbounded accumulation
    if (sortedActive.length > 20) {
      sortedActive.length = 20;
    }
    // Guarantee 100% unique, distinct color per active agent ("une couleur par IA")
    const usedColors = new Set<string>();
    for (let i = 0; i < sortedActive.length; i++) {
      const ag = sortedActive[i];
      let c = ag.color;
      if (!c || usedColors.has(c)) {
        c = this.resolveAgentColor(ag.agentId, undefined, ag.agentName, i);
      }
      usedColors.add(c);
      ag.color = c;
    }

    this.activeAgents = sortedActive;
    this.agentTrails = nextTrails;
    this.aiTrail = mergedGlobalTrail.slice(-64);
    this.saveLocalAiCache();

    const head = this.activeAgents[0];
    if (head) {
      this.aiTelemetry = {
        target: head.target,
        action: head.action,
        details: head.details,
        timestamp: head.timestamp,
        nodeId: head.nodeId,
        agentName: head.agentName,
        agentId: head.agentId,
        color: head.color,
      };
      this.lastTelemetryTs = head.timestamp;
    } else {
      this.aiTelemetry = null;
    }

    if (anyNew && latestAutoFocusId && this.settings.aiAutoCam) {
      this.requestFocusSymbol(latestAutoFocusId);
    }
  }

  clearAiTrail() {
    this.lastTelemetrySig = '';
    this.aiTrail = [];
    this.agentTrails = {};
    this.activeAgents = [];
    this.aiTelemetry = null;
    this.saveLocalAiCache();
  }

  saveLocalSettings(syncBackend = true) {
    try {
      if (typeof localStorage !== 'undefined') {
        localStorage.setItem('aetherscope_settings', JSON.stringify(this.settings));
      }
    } catch {
      // ignore storage quota errors
    }
    if (syncBackend && typeof window !== 'undefined') {
      this.syncSettingsToBackend();
    }
  }

  private _syncTimer: any = null;
  cancelPendingSettingsSync() {
    if (this._syncTimer) {
      clearTimeout(this._syncTimer);
      this._syncTimer = null;
    }
  }

  syncSettingsToBackend() {
    this.cancelPendingSettingsSync();
    this._syncTimer = setTimeout(async () => {
      try {
        await api.saveSettings({
          exclusions: this.settings.exclusions,
          active_cve_rules: this.settings.activeCveRules.length > 0 ? this.settings.activeCveRules : undefined,
          ignored_cwes: this.settings.ignoredCwes,
          show_alerts: this.settings.showAlerts,
          show_cwe_bubbles: this.settings.showCweBubbles,
          show_cwe_titles: this.settings.showCweTitles,
          show_folder_titles: this.settings.showFolderTitles,
          show_file_titles: this.settings.showFileTitles,
          low_memory_mode: this.settings.lowMemoryMode,
          ui_settings: this.settings as any,
          rescan: false,
        });
      } catch {
        // standalone offline mode
      }
    }, 250);
  }

  toggleAlerts(): boolean {
    this.settings.showAlerts = !this.settings.showAlerts;
    this.saveLocalSettings();
    this.filterVersion += 1;
    return this.settings.showAlerts;
  }

  toggleCweBubbles(): boolean {
    this.settings.showCweBubbles = !this.settings.showCweBubbles;
    this.saveLocalSettings();
    this.filterVersion += 1;
    return this.settings.showCweBubbles;
  }

  toggleCweTitles(): boolean {
    this.settings.showCweTitles = !this.settings.showCweTitles;
    this.saveLocalSettings();
    this.filterVersion += 1;
    return this.settings.showCweTitles;
  }

  toggleFolderTitles(): boolean {
    this.settings.showFolderTitles = !this.settings.showFolderTitles;
    this.settings.showFolderBadges = this.settings.showFolderTitles;
    this.saveLocalSettings();
    this.filterVersion += 1;
    return this.settings.showFolderTitles;
  }

  toggleFolderMembranes(): boolean {
    this.settings.showFolderMembranes = !this.settings.showFolderMembranes;
    this.saveLocalSettings();
    this.filterVersion += 1;
    if (this.engine) {
      this.engine.handleResize();
    }
    return this.settings.showFolderMembranes;
  }

  toggleFileTitles(): boolean {
    this.settings.showFileTitles = !this.settings.showFileTitles;
    this.saveLocalSettings();
    this.filterVersion += 1;
    return this.settings.showFileTitles;
  }

  toggleAiLines(): boolean {
    this.settings.showAiLines = !this.settings.showAiLines;
    this.saveLocalSettings();
    return this.settings.showAiLines;
  }

  toggleAiNames(): boolean {
    this.settings.showAiNames = !this.settings.showAiNames;
    this.saveLocalSettings();
    return this.settings.showAiNames;
  }

  isAgentInactive(ag: { timestamp: number }, timeoutMs = AI_INACTIVITY_TIMEOUT_MS): boolean {
    if (!ag || typeof ag.timestamp !== 'number' || ag.timestamp <= 0) return true;
    const ts = ag.timestamp < 1e11 ? ag.timestamp * 1000 : ag.timestamp;
    return (Date.now() - ts) >= timeoutMs;
  }

  get isLowMemoryMode(): boolean {
    return Boolean(this.settings.lowMemoryMode || (this.graph.nodes && this.graph.nodes.length > 2500));
  }

  /**
   * Index d'adjacence nœud -> positions d'arêtes, construit une seule fois par graphe.
   * Remplace les balayages O(E) (250k arêtes) faits à chaque frame / survol.
   * Champ volontairement non réactif (pas de proxy Svelte sur 500k entrées).
   */
  edgeIndex: Map<string, number[]> = new Map();

  private buildEdgeIndex(edges: AffiliationEdge[]) {
    const idx = new Map<string, number[]>();
    for (let i = 0; i < edges.length; i++) {
      const e = edges[i];
      let a = idx.get(e.source);
      if (!a) {
        a = [];
        idx.set(e.source, a);
      }
      a.push(i);
      if (e.target !== e.source) {
        let b = idx.get(e.target);
        if (!b) {
          b = [];
          idx.set(e.target, b);
        }
        b.push(i);
      }
    }
    this.edgeIndex = idx;
  }

  /** Arêtes incidentes à un nœud en O(degré) au lieu de O(E). */
  incidentEdges(id: string | null | undefined): AffiliationEdge[] {
    if (!id) return [];
    const positions = this.edgeIndex.get(id);
    if (!positions || positions.length === 0) return [];
    const edges = this.graph.edges;
    const out: AffiliationEdge[] = new Array(positions.length);
    for (let i = 0; i < positions.length; i++) out[i] = edges[positions[i]];
    return out;
  }

  toggleLowMemoryMode(): boolean {
    this.settings.lowMemoryMode = !this.settings.lowMemoryMode;
    this.saveLocalSettings();
    this.filterVersion += 1;
    if (this.engine) {
      this.engine.handleResize();
    }
    return this.settings.lowMemoryMode;
  }

  toggleSound(): boolean {
    this.settings.soundEnabled = !this.settings.soundEnabled;
    this.saveLocalSettings();
    if (this.settings.soundEnabled) {
      playSpatialTone(true, 'action');
    }
    return this.settings.soundEnabled;
  }

  toggleRadar(): boolean {
    this.showRadar = !this.showRadar;
    try {
      if (typeof localStorage !== 'undefined') {
        localStorage.setItem('aetherscope_show_radar', String(this.showRadar));
      }
    } catch {
      // ignore storage quota errors
    }
    return this.showRadar;
  }

  requestCameraFit() {
    this.fitRequestTick += 1;
  }

  requestFocusSymbol(symbolId: string) {
    this.focusTargetId = symbolId;
    this.focusRequestTick += 1;
  }

  toggleLayer(layer: string) {
    this.disabledLayers = {
      ...this.disabledLayers,
      [layer]: !this.disabledLayers[layer],
    };
    this.filterVersion += 1;
  }

  setAllLayers(enableAll: boolean) {
    if (enableAll) {
      this.disabledLayers = {};
    } else {
      const next: Record<string, boolean> = {};
      for (const l of ['ui', 'action', 'domain', 'database', 'config', 'utility', 'docs']) {
        next[l] = true;
      }
      this.disabledLayers = next;
    }
    this.filterVersion += 1;
  }

  toggleModule(folder: string) {
    this.disabledModules = {
      ...this.disabledModules,
      [folder]: !this.disabledModules[folder],
    };
    this.filterVersion += 1;
  }

  setAllModules(enableAll: boolean) {
    if (enableAll) {
      this.disabledModules = {};
    } else {
      const next: Record<string, boolean> = {};
      for (const n of this.graph.nodes) {
        next[n.folder || n.cluster_id || 'root'] = true;
      }
      this.disabledModules = next;
    }
    this.filterVersion += 1;
  }

  toggleRelation(category: string) {
    const key = normalizeEdgeRelation(category);
    this.disabledRelations = {
      ...this.disabledRelations,
      [key]: !this.disabledRelations[key],
    };
    this.filterVersion += 1;
  }

  setAllRelations(enableAll: boolean, keys: string[] = []) {
    if (enableAll) {
      this.disabledRelations = {};
    } else {
      const next: Record<string, boolean> = {};
      for (const k of keys) next[normalizeEdgeRelation(k)] = true;
      this.disabledRelations = next;
    }
    this.filterVersion += 1;
  }

  togglePipelineHighlight() {
    this.pipelineHighlight = !this.pipelineHighlight;
    this.filterVersion += 1;
  }

  resetFilters() {
    this.disabledLayers = {};
    this.disabledRelations = {};
    this.disabledModules = {};
    this.pipelineHighlight = false;
    this.filterVersion += 1;
  }

  openDoc(mode?: 'library' | 'folder' | 'symbol' | 'system', filePath?: string) {
    if (typeof window !== 'undefined' && window.innerWidth < 940) {
      this.isInspectorOpen = false;
    }
    if (filePath) {
      this.docSelectedPath = filePath;
    }
    if (mode) this.docMode = mode;
    else if (filePath) this.docMode = 'library';
    else if (this.activeSymbol) this.docMode = 'symbol';
    else if (this.selectedFolder) this.docMode = 'folder';
    else this.docMode = 'library';
    this.isDocPanelOpen = true;
  }

  openPromptModal(tab: 'context' | 'master' | 'sysprompt' | 'mcp' = 'context') {
    this.promptModalTab = tab;
    this.isPromptModalOpen = true;
  }

  requestSnapshot() {
    this.snapshotRequestTick += 1;
  }

  togglePhysicsPaused() {
    this.physicsPaused = !this.physicsPaused;
  }

  isCweIgnored(ruleId?: string, cveId?: string): boolean {
    const ignored = this.settings.ignoredCwes;
    if (!ignored || ignored.length === 0) return false;
    const r = String(ruleId || '').toUpperCase().trim();
    const c = String(cveId || '').toUpperCase().trim();
    return ignored.some((item) => {
      const ig = item.toUpperCase().trim();
      return Boolean(ig) && (ig === r || ig === c || (r && r.includes(ig)) || (c && c.includes(ig)));
    });
  }

  ignoreCweRule(ruleOrCve: string) {
    const token = ruleOrCve.trim();
    if (!token) return;
    if (!this.settings.ignoredCwes.includes(token)) {
      this.settings.ignoredCwes = [...this.settings.ignoredCwes, token];
      this.saveLocalSettings();
      this.filterVersion += 1;
    }
  }

  unignoreCweRule(ruleOrCve: string) {
    this.settings.ignoredCwes = this.settings.ignoredCwes.filter((r) => r !== ruleOrCve);
    this.saveLocalSettings();
    this.filterVersion += 1;
  }

  restoreAllCweRules() {
    this.settings.ignoredCwes = [];
    this.saveLocalSettings();
    this.filterVersion += 1;
  }

  // Derived computed states
  filteredNodes = $derived(
    this.searchQuery.trim() === ''
      ? this.graph.nodes
      : this.graph.nodes.filter(
          (n) =>
            n.name.toLowerCase().includes(this.searchQuery.toLowerCase()) ||
            n.file_path.toLowerCase().includes(this.searchQuery.toLowerCase()) ||
            String(n.kind).toLowerCase().includes(this.searchQuery.toLowerCase())
        )
  );

  rawViolations = $derived.by(() => {
    const list: CveAnomalyRecord[] = [];
    const seen = new Set<string>();
    const pushDedup = (v: CveAnomalyRecord) => {
      const key = `${(v.file_path || '').toLowerCase()}|${v.line_number || 0}|${(v.rule_id || v.cve_id || '').toUpperCase()}`;
      if (seen.has(key)) return;
      seen.add(key);
      list.push(v);
    };
    // Prefer structured symbol-level cve_anomalies first so file-level summary strings never shadow real CWE records
    for (const node of this.graph.nodes) {
      if (!node.is_file) {
        if (node.anomalies && node.anomalies.length > 0) {
          for (const a of node.anomalies) pushDedup(a);
        }
        if (node.violations && node.violations.length > 0) {
          for (const v of node.violations) pushDedup(v);
        }
      }
    }
    for (const node of this.graph.nodes) {
      if (node.is_file) {
        if (node.anomalies && node.anomalies.length > 0) {
          for (const a of node.anomalies) pushDedup(a);
        }
        if (node.violations && node.violations.length > 0) {
          for (const v of node.violations) pushDedup(v);
        }
      }
    }
    return list;
  });

  allViolations = $derived(
    this.rawViolations.filter((v) => !this.isCweIgnored(v.rule_id, v.cve_id))
  );

  criticalViolations = $derived(
    this.allViolations.filter((v) => v.severity === 'CRITICAL')
  );

  orphanNodes = $derived(
    this.graph.nodes.filter((n) => n.is_orphan || (n.in_degree === 0 && n.out_degree === 0))
  );

  hotspotNodes = $derived(
    this.graph.nodes.filter((n) => n.cyclomatic_complexity >= 10)
  );

  private recomputeFolderEdits(nodes: SymbolBubble[]) {
    const map: Record<string, {
      modif: number;
      text: number;
      new_file: number;
      new_folder: number;
      violation: number;
      lastTs: number;
    }> = {};

    for (const n of nodes) {
      const ek = n.edit_kind || (
        n.git_status === 'violation' ? 'violation'
          : n.git_status === 'new_folder' ? 'new_folder'
            : n.git_status === 'untracked' ? 'new_file'
              : n.git_status === 'text' ? 'text'
                : n.git_status === 'modified' ? 'modif'
                  : 'none'
      );
      if (ek === 'none') continue;
      const folder = n.folder || n.cluster_id || 'root';
      if (!map[folder]) {
        map[folder] = { modif: 0, text: 0, new_file: 0, new_folder: 0, violation: 0, lastTs: 0 };
      }
      map[folder][ek] += 1;
      if ((n.last_edit_ts || 0) > map[folder].lastTs) {
        map[folder].lastTs = n.last_edit_ts || 0;
      }
    }

    const next: Record<string, { kind: EditActivityKind; count: number; lastTs: number; label: string }> = {};
    for (const [folder, counts] of Object.entries(map)) {
      const total = counts.violation + counts.new_folder + counts.new_file + counts.text + counts.modif;
      if (total === 0) continue;
      let kind: EditActivityKind = 'modif';
      let label = `✏️ MODIF (${counts.modif})`;
      if (counts.violation > 0) {
        kind = 'violation';
        label = `🚨 FAILLE (${counts.violation})`;
      } else if (counts.new_folder > 0) {
        kind = 'new_folder';
        label = `📁✨ NOUVEAU DOSSIER`;
      } else if (counts.new_file > 0) {
        kind = 'new_file';
        label = `✨ +FICHIER (${counts.new_file})`;
      } else if (counts.text > 0 && counts.modif === 0) {
        kind = 'text';
        label = `📝 TEXTE/DOC (${counts.text})`;
      } else if (counts.text > 0 && counts.modif > 0) {
        kind = 'modif';
        label = `✏️ CODE (${counts.modif}) · 📝 DOC (${counts.text})`;
      }
      next[folder] = { kind, count: total, lastTs: counts.lastTs, label };
    }
    this.folderEdits = next;
  }

  private normalizeProjectKey(p?: string | null): string {
    return String(p || '')
      .replace(/^\\\\\?\\/, '')
      .replace(/\\/g, '/')
      .replace(/\/+$/, '')
      .trim()
      .toLowerCase();
  }

  // Actions
  setGraph(gIn: AetherGraph, isIncremental = false) {
    const g = decodeCompactGraph(gIn);
    const rawNodes = Array.isArray(g?.nodes) ? g.nodes : [];
    const prevNodes = this.graph.nodes || [];
    const prevPathKey = this.normalizeProjectKey(this.graph.project_path);
    const nextPathKey = this.normalizeProjectKey(g?.project_path);
    const isSameProject =
      prevNodes.length > 0 &&
      (prevPathKey && nextPathKey
        ? prevPathKey === nextPathKey
        : !g?.project_name || g.project_name === this.graph.project_name);
    const isProjectSwitch = prevNodes.length > 0 && !isSameProject;
    // Never treat a different project as an incremental edit (even when triggered by SSE/polling)
    const incremental = isSameProject && (isIncremental || isSameProject);

    if (isProjectSwitch) {
      this.cancelPendingSettingsSync();
      this.knownTrackedFolders.clear();
      this.lastGitSignature = '';
      this.prevGitFileStates.clear();
      this.folderEdits = {};
      this.activeSymbol = null;
      this.selectedFolder = null;
      this.ideOpenFiles = [];
      this.ideActiveFile = null;
      this.ideTargetLine = null;
    }

    const prevMap = new Map<string, SymbolBubble>();
    const prevFolders = new Set<string>();
    const folderSums = new Map<string, { sx: number; sy: number; count: number }>();

    if (incremental) {
      for (const pn of prevNodes) {
        prevMap.set(pn.id, pn);
        const f = pn.folder || pn.cluster_id || 'root';
        prevFolders.add(f);
        if (Number.isFinite(pn.x) && Number.isFinite(pn.y)) {
          const cur = folderSums.get(f) || { sx: 0, sy: 0, count: 0 };
          cur.sx += pn.x;
          cur.sy += pn.y;
          cur.count += 1;
          folderSums.set(f, cur);
        }
      }
    }

    const nowTs = typeof performance !== 'undefined' ? performance.now() : Date.now();

    const changedFilesNorm = new Set<string>(
      (this.lastChangedFiles || []).map((p) => p.replace(/\\/g, '/').toLowerCase().trim()).filter(Boolean)
    );
    const resolveNewFolderCenter = (targetFolder: string): { cx: number; cy: number } => {
      const existing = folderSums.get(targetFolder);
      if (existing && existing.count > 0) {
        return { cx: existing.sx / existing.count, cy: existing.sy / existing.count };
      }
      // Look for nearest ancestor folder in folderSums
      let cur = targetFolder.replace(/\\/g, '/');
      while (cur.includes('/')) {
        cur = cur.slice(0, cur.lastIndexOf('/'));
        const parentSum = folderSums.get(cur);
        if (parentSum && parentSum.count > 0) {
          let hash = 0;
          for (let i = 0; i < targetFolder.length; i++) {
            hash = (hash * 31 + targetFolder.charCodeAt(i)) | 0;
          }
          const angle = ((Math.abs(hash) % 360) * Math.PI) / 180;
          const cx = parentSum.sx / parentSum.count + Math.cos(angle) * 145;
          const cy = parentSum.sy / parentSum.count + Math.sin(angle) * 145;
          folderSums.set(targetFolder, { sx: cx, sy: cy, count: 1 });
          return { cx, cy };
        }
      }
      const rootSum = folderSums.get('root');
      let hash = 0;
      for (let i = 0; i < targetFolder.length; i++) {
        hash = (hash * 31 + targetFolder.charCodeAt(i)) | 0;
      }
      const angle = ((Math.abs(hash) % 360) * Math.PI) / 180;
      const baseCx = rootSum && rootSum.count > 0 ? rootSum.sx / rootSum.count : 0;
      const baseCy = rootSum && rootSum.count > 0 ? rootSum.sy / rootSum.count : 0;
      const cx = baseCx + Math.cos(angle) * 210;
      const cy = baseCy + Math.sin(angle) * 210;
      folderSums.set(targetFolder, { sx: cx, sy: cy, count: 1 });
      return { cx, cy };
    };

    const isHuge = rawNodes.length > 2500 || this.settings.lowMemoryMode;

    const normalizedNodes = rawNodes.map((rawNode) => {
      const meta = rawNode.metadata || {};
      const rawM = (rawNode.methods && rawNode.methods.length > 0) ? rawNode.methods : meta.methods;
      const methods = (rawM && rawM.length > 0)
        ? rawM.map((m) => ({
            ...m,
            signature:
              m.signature ||
              `${m.is_async ? 'async ' : ''}${m.name}(${m.args || ''})${m.returns ? ` -> ${m.returns}` : ''}`,
            visibility: m.visibility || '+',
            line: m.line ?? rawNode.line_number ?? 1,
          }))
        : EMPTY_METHODS;

      const rawA = (rawNode.attributes && rawNode.attributes.length > 0) ? rawNode.attributes : meta.attributes;
      const attributes = (rawA && rawA.length > 0)
        ? rawA.map((a) => ({
            ...a,
            attr_type: a.attr_type || a.type || 'any',
            visibility: a.visibility || '+',
          }))
        : EMPTY_ATTRIBUTES;

      const rawAnomalies =
        rawNode.anomalies && rawNode.anomalies.length > 0 ? rawNode.anomalies : meta.cve_anomalies;
      let anomalies = EMPTY_ANOMALIES;
      if (rawAnomalies && rawAnomalies.length > 0) {
        anomalies = rawAnomalies.map((a) => {
          const isMax = isLinesExceededAnomaly(a);
          return {
            ...a,
            cve_id: isMax ? 'CONTRACT / ARCH-BUDGET-EXCEEDED' : a.cve_id || a.cwe_class || 'CWE',
            cwe_class: isMax ? 'CONTRACT_BUDGET' : a.cwe_class || a.cve_id || 'CWE',
            title: isMax
              ? (String(a.rule_id || '').toUpperCase() === 'RULE_MAX_FILES' ? 'Dépassement Budget Fichiers' : 'Dépassement Budget Lignes')
              : a.title || a.rule_id || a.cve_id || 'Security Alert',
            description: a.description || a.message || '',
          };
        });
      } else if (meta.violations && meta.violations.length > 0) {
        anomalies = meta.violations.map((msg) => {
          const ruleMatch = msg.match(/^\[([^\]]+)\]/);
          const parsedRule = ruleMatch ? ruleMatch[1].trim() : '';
          const metaParens = msg.match(/^\[[^\]]+\]\s*\(([^)]+)\)/);
          let parsedCve = '';
          let parsedSev = '';
          if (metaParens) {
            const parts = metaParens[1].split('|').map((s) => s.trim());
            if (parts.length >= 2) {
              parsedCve = parts[0];
              parsedSev = parts[1];
            } else {
              parsedSev = parts[0];
            }
          }
          const lineMatch = msg.match(/\bL(\d+):/);
          const parsedLine = lineMatch ? parseInt(lineMatch[1], 10) : (rawNode.line_number || 1);
          if (!parsedCve) {
            const inlineCwe = msg.match(/\b(CWE-\d+|AETHER-[A-Z]+-\d+)\b/i);
            if (inlineCwe) parsedCve = inlineCwe[1].toUpperCase();
          }
          const isForbiddenImport =
            parsedRule === 'RULE_FORBIDDEN_IMPORT' ||
            msg.includes('RULE_FORBIDDEN_IMPORT') ||
            msg.includes('Forbidden import');
          const isContractRule =
            isForbiddenImport ||
            parsedRule.startsWith('RULE_FORBIDDEN_') ||
            msg.includes('RULE_FORBIDDEN_');
          const isMaxFiles = parsedRule === 'RULE_MAX_FILES' || msg.includes('RULE_MAX_FILES');
          const isMaxLines =
            !isContractRule &&
            !isMaxFiles &&
            (parsedRule === 'RULE_MAX_LINES' ||
              msg.includes('RULE_MAX_LINES') ||
              msg.includes('ARCH-BUDGET-EXCEEDED') ||
              msg.includes('maximum line limit') ||
              msg.includes('BUDGET LIGNES'));
          const isBudgetWarn = isMaxLines || isMaxFiles;
          const effectiveRule = parsedRule || (isMaxFiles ? 'RULE_MAX_FILES' : isMaxLines ? 'RULE_MAX_LINES' : 'SAST-VIOLATION');
          const effectiveCve = isBudgetWarn
            ? 'CONTRACT / ARCH-BUDGET-EXCEEDED'
            : isContractRule
              ? (parsedCve || 'CWE-1075')
              : (parsedCve || parsedRule || 'CWE-SAST');
          const effectiveSev = isBudgetWarn ? 'WARNING' : (parsedSev || 'HIGH');
          return {
            rule_id: effectiveRule,
            cve_id: effectiveCve,
            cwe_class: isBudgetWarn ? 'CONTRACT_BUDGET' : effectiveCve,
            severity: effectiveSev,
            title: isMaxFiles ? 'Dépassement Budget Fichiers' : isMaxLines ? 'Dépassement Budget Lignes' : effectiveRule,
            description: msg,
            message: msg,
            remediation: isMaxFiles
              ? 'Scinder le dossier ou ajuster max_files_per_folder dans le contrat BLAKE3.'
              : isMaxLines
                ? 'Découper le fichier ou ajuster la limite max_lines dans le contrat BLAKE3.'
                : isContractRule
                  ? 'Corriger la violation du contrat du dossier (README.md) ou ajuster ses règles puis re-signer le contrat.'
                  : 'Inspecter la source et sceller les entrées/sorties.',
            file_path: rawNode.file_path,
            line_number: parsedLine,
          };
        });
      }

      const folder = rawNode.folder || rawNode.cluster_id || 'root';
      const loc = rawNode.loc || rawNode.lines_count || meta.lines || 1;
      const cc = rawNode.cyclomatic_complexity || rawNode.complexity || 1;
      const isText = isTextOrDocFile(rawNode.file_path, rawNode.layer, String(rawNode.kind));

      const prelimAlertKind = getNodeAlertKind({
        ...rawNode,
        loc,
        anomalies,
        metadata: meta,
      });
      const isPureLinesWarn = prelimAlertKind === 'lines_exceeded';
      const effectiveHasSec = isPureLinesWarn ? false : Boolean(rawNode.has_security_violation);

      // Heap Optimization: Prune excessive metadata strings on massive graphs (>2500 nodes)
      let docstring = rawNode.docstring || '';
      if (isHuge && docstring.length > 240) {
        docstring = docstring.slice(0, 240) + '...';
      }
      if (isHuge && meta.raw_content && !isText) {
        delete meta.raw_content;
      }

      let nodeGitStatus: SymbolBubble['git_status'] = rawNode.git_status;
      let editKind: EditActivityKind = rawNode.edit_kind || 'none';
      let lastEditTs = rawNode.last_edit_ts || 0;
      let birthTime = rawNode.birth_time;
      let posX = rawNode.x;
      let posY = rawNode.y;

      const prev = incremental ? prevMap.get(rawNode.id) : undefined;
      if (prev) {
        // Preserve live physics coordinates & birth_time so navigation never jumps or resets!
        if (Number.isFinite(prev.x)) posX = prev.x;
        if (Number.isFinite(prev.y)) posY = prev.y;
        birthTime = prev.birth_time;
        nodeGitStatus = prev.git_status || nodeGitStatus;
        editKind = prev.edit_kind || editKind;
        lastEditTs = prev.last_edit_ts || 0;

        // Detect live AST modification on this node
        const locChanged = loc !== prev.loc;
        const ccChanged = cc !== prev.cyclomatic_complexity;
        const docChanged = (rawNode.docstring || '') !== (prev.docstring || '');
        const methodsChanged = methods.length !== (prev.methods?.length || 0);
        const anomChanged = anomalies.length !== (prev.anomalies?.length || 0);
        const hashChanged = Boolean(
          (meta.blake3_hash && prev.metadata?.blake3_hash && meta.blake3_hash !== prev.metadata.blake3_hash) ||
            (meta.file_blake3_hash &&
              prev.metadata?.file_blake3_hash &&
              meta.file_blake3_hash !== prev.metadata.file_blake3_hash)
        );
        const normNodeFile = (rawNode.file_path || '').replace(/\\/g, '/').toLowerCase().trim();
        const fileTouchedByWatcher =
          normNodeFile.length > 0 &&
          (changedFilesNorm.has(normNodeFile) ||
            Array.from(changedFilesNorm).some(
              (cf) => normNodeFile.endsWith('/' + cf) || cf.endsWith('/' + normNodeFile)
            ));
        const secAnomCount = anomalies.filter((a) => !isLinesExceededAnomaly(a)).length;
        const prevSecAnomCount = (prev.anomalies || []).filter((a) => !isLinesExceededAnomaly(a)).length;

        if (
          locChanged ||
          ccChanged ||
          docChanged ||
          methodsChanged ||
          anomChanged ||
          hashChanged ||
          fileTouchedByWatcher
        ) {
          lastEditTs = nowTs;
          if (secAnomCount > prevSecAnomCount || Boolean(effectiveHasSec && !prev.has_security_violation)) {
            editKind = 'violation';
            nodeGitStatus = 'violation';
          } else if (isText || (docChanged && !locChanged && !ccChanged)) {
            editKind = 'text';
            nodeGitStatus = 'text';
          } else {
            editKind = 'modif';
            nodeGitStatus = 'modified';
          }
        }
      } else if (incremental) {
        // Brand new node created during live session!
        birthTime = nowTs;
        lastEditTs = nowTs;
        const isNewFolder = !prevFolders.has(folder) && !this.knownTrackedFolders.has(folder);
        if (isNewFolder) {
          editKind = 'new_folder';
          nodeGitStatus = 'new_folder';
        } else if (isText) {
          editKind = 'text';
          nodeGitStatus = 'text';
        } else {
          editKind = 'new_file';
          nodeGitStatus = 'untracked';
        }
        // Spawn inside parent or cohesive new folder cell centroid
        const fCenter = resolveNewFolderCenter(folder);
        posX = fCenter.cx + (Math.random() - 0.5) * 38;
        posY = fCenter.cy + (Math.random() - 0.5) * 38;
      } else {
        this.knownTrackedFolders.add(folder);
      }

      if ((!nodeGitStatus || nodeGitStatus === 'clean') && this.gitStatus && Array.isArray(this.gitStatus.files)) {
        const cleanPath = (p: string) => p.replace(/\\/g, '/').toLowerCase().trim();
        const np = cleanPath(rawNode.file_path || '');
        const match = this.gitStatus.files.find((f) => {
          const fp = cleanPath(f.path);
          return np === fp || np.endsWith(fp) || fp.endsWith(np);
        });
        if (match) {
          const isViolation =
            (match.has_security_violation || match.ears_violation || effectiveHasSec) && !isPureLinesWarn;
          if (isViolation) {
            nodeGitStatus = 'violation';
            editKind = 'violation';
          } else if (match.status === 'untracked' || match.status === 'added') {
            if (!this.knownTrackedFolders.has(folder) && incremental) {
              nodeGitStatus = 'new_folder';
              editKind = 'new_folder';
            } else if (isText) {
              nodeGitStatus = 'text';
              editKind = 'text';
            } else {
              nodeGitStatus = 'untracked';
              editKind = 'new_file';
            }
          } else if (isText) {
            nodeGitStatus = 'text';
            editKind = 'text';
          } else {
            nodeGitStatus = 'modified';
            editKind = 'modif';
          }
        }
      }

      return {
        ...rawNode,
        has_security_violation: effectiveHasSec,
        docstring,
        x: posX,
        y: posY,
        birth_time: birthTime,
        git_status: nodeGitStatus || 'clean',
        edit_kind: editKind,
        last_edit_ts: lastEditTs,
        folder,
        cluster_id: rawNode.cluster_id || getArchitecturalModule(folder),
        loc,
        cyclomatic_complexity: cc,
        is_orphan: Boolean(
          rawNode.is_orphan ?? rawNode.is_dead_code ?? (rawNode.in_degree === 0 && rawNode.out_degree === 0)
        ),
        methods,
        attributes,
        anomalies,
      };
    });

    this.recomputeFolderEdits(normalizedNodes);

    if (g && Array.isArray(g.nodes)) {
      g.nodes.length = 0; // Free raw JSON objects from memory
    }
    if (g && (g as any).dataflow_graph) {
      delete (g as any).dataflow_graph;
    }

    this.nodeById.clear();
    for (let i = 0; i < normalizedNodes.length; i++) {
      const n = normalizedNodes[i];
      this.nodeById.set(n.id, n);
    }

    const normalizedEdges = Array.isArray(g?.edges) ? g.edges : [];
    this.buildEdgeIndex(normalizedEdges);

    this.graph = {
      ...g,
      nodes: normalizedNodes,
      edges: normalizedEdges,
      clusters: g?.clusters || {},
    };
    this.syncTelemetryCoordinates();
    if (normalizedNodes.length > 2500 && !incremental) {
      this.lodLevel = 1;
      this.settings.lowMemoryMode = true;
    }
    if (normalizedNodes.length > 0 && !this.activeSymbol) {
      this.activeSymbol = normalizedNodes[0];
    } else if (this.activeSymbol) {
      const updatedActive = normalizedNodes.find((n) => n.id === this.activeSymbol?.id);
      if (updatedActive) this.activeSymbol = updatedActive;
    }
    if (this.engine) {
      this.engine.syncGraphToEngine(!incremental);
    }
    if (isProjectSwitch) {
      this.requestCameraFit();
    }
  }

  async fetchGitStatus(forceRefresh = false): Promise<GitStatusResponse | null> {
    try {
      const data = await api.getGitStatus();

      if (!data) return null;

      const cleanPath = (p: string) => p.replace(/\\/g, '/').toLowerCase().trim();
      const files = Array.isArray(data.files) ? data.files : [];
      const sig = files
        .map((f) => `${cleanPath(f.path)}:${f.status}:${f.has_security_violation ? 1 : 0}:${f.cwe_count}:${f.ears_violation ? 1 : 0}`)
        .sort()
        .join('|');

      // Zero re-init if Git status hasn't changed!
      if (!forceRefresh && this.lastGitSignature !== '' && sig === this.lastGitSignature) {
        return data;
      }

      const isInitialGitLoad = this.lastGitSignature === '';
      this.lastGitSignature = sig;
      this.gitStatus = data;

      const gitMap = new Map<string, GitFileChange>();
      const newlyChangedPaths = new Set<string>();
      for (const f of files) {
        const cp = cleanPath(f.path);
        gitMap.set(cp, f);
        const stateToken = `${f.status}:${f.cwe_count}:${f.ears_violation ? 1 : 0}`;
        if (!isInitialGitLoad && this.prevGitFileStates.get(cp) !== stateToken) {
          newlyChangedPaths.add(cp);
        }
      }
      this.prevGitFileStates.clear();
      for (const [cp, f] of gitMap.entries()) {
        this.prevGitFileStates.set(cp, `${f.status}:${f.cwe_count}:${f.ears_violation ? 1 : 0}`);
      }

      // Identify folders that have at least one clean (already tracked) file
      const trackedFolders = new Set<string>(this.knownTrackedFolders);
      for (const n of this.graph.nodes) {
        const np = cleanPath(n.file_path || '');
        const m = gitMap.get(np);
        if (!m || (m.status !== 'untracked' && m.status !== 'added')) {
          trackedFolders.add(n.folder || n.cluster_id || 'root');
        }
      }

      const nowTs = typeof performance !== 'undefined' ? performance.now() : Date.now();

      for (const n of this.graph.nodes) {
        const nodePath = cleanPath(n.file_path || '');
        let match = gitMap.get(nodePath);
        let matchedKey = nodePath;
        if (!match && nodePath) {
          for (const [fPath, f] of gitMap.entries()) {
            if (nodePath.endsWith(fPath) || fPath.endsWith(nodePath)) {
              match = f;
              matchedKey = fPath;
              break;
            }
          }
        }

        const folder = n.folder || n.cluster_id || 'root';
        const isText = isTextOrDocFile(n.file_path, n.layer, String(n.kind));

        if (match) {
          const isLines = getNodeAlertKind(n) === 'lines_exceeded';
          const isViolation =
            (match.has_security_violation || match.ears_violation || Boolean(n.has_security_violation)) && !isLines;
          if (isViolation) {
            n.git_status = 'violation';
            n.edit_kind = 'violation';
          } else if (match.status === 'untracked' || match.status === 'added') {
            if (!trackedFolders.has(folder)) {
              n.git_status = 'new_folder';
              n.edit_kind = 'new_folder';
            } else if (isText) {
              n.git_status = 'text';
              n.edit_kind = 'text';
            } else {
              n.git_status = 'untracked';
              n.edit_kind = 'new_file';
            }
          } else if (isText) {
            n.git_status = 'text';
            n.edit_kind = 'text';
          } else {
            n.git_status = 'modified';
            n.edit_kind = 'modif';
          }

          if (newlyChangedPaths.has(matchedKey) || (!n.last_edit_ts && !isInitialGitLoad)) {
            n.last_edit_ts = nowTs;
          }
        } else {
          n.git_status = 'clean';
          n.edit_kind = 'none';
        }
      }

      this.recomputeFolderEdits(this.graph.nodes);

      // Update WebGL instance attributes in-place WITHOUT resetting camera, positions, or physics!
      if (this.engine && typeof this.engine.updateGitAndEditHighlights === 'function') {
        this.engine.updateGitAndEditHighlights();
      }
      return data;
    } catch {
      return null;
    }
  }

  openFileInIde(filePath: string, targetLine?: number | null) {
    if (!filePath) return;
    if (!this.ideOpenFiles.includes(filePath)) {
      this.ideOpenFiles = [...this.ideOpenFiles, filePath];
    }
    this.ideActiveFile = filePath;
    if (typeof targetLine === 'number' && targetLine > 0) {
      this.ideTargetLine = targetLine;
    }
    this.ideTargetTick++;
  }

  closeIdeTab(filePath: string) {
    const idx = this.ideOpenFiles.indexOf(filePath);
    if (idx !== -1) {
      this.ideOpenFiles = this.ideOpenFiles.filter((p) => p !== filePath);
      if (this.ideActiveFile === filePath) {
        if (this.ideOpenFiles.length > 0) {
          const nextIdx = Math.min(idx, this.ideOpenFiles.length - 1);
          this.ideActiveFile = this.ideOpenFiles[nextIdx];
        } else {
          this.ideActiveFile = null;
          this.ideTargetLine = null;
        }
      }
    }
  }

  closeAllIdeTabs() {
    this.ideOpenFiles = [];
    this.ideActiveFile = null;
    this.ideTargetLine = null;
  }

  toggleZenMode() {
    this.ideZenMode = !this.ideZenMode;
  }

  applyProjectStatus(
    status:
      | {
          project_type?: string;
          supported_views?: string[];
          active_view_mode?: string;
          active_view?: string;
          code?: unknown;
          vault?: unknown;
        }
      | null
      | undefined
  ) {
    if (!status) return;
    const rawType = String(status.project_type || '').trim();
    if (!rawType && !status.code && !status.vault) return;
    if (rawType === 'PureObsidianVault') {
      this.projectType = 'PureObsidianVault';
    } else if (rawType === 'Mixed') {
      this.projectType = 'Mixed';
    } else if (status.code && status.vault) {
      this.projectType = 'Mixed';
    } else if (!status.code && status.vault) {
      this.projectType = 'PureObsidianVault';
    } else {
      this.projectType = 'PureCode';
    }

    if (Array.isArray(status.supported_views) && status.supported_views.length > 0) {
      this.supportedViews = status.supported_views;
    } else {
      this.supportedViews =
        this.projectType === 'Mixed'
          ? ['code', 'vault-notes']
          : this.projectType === 'PureObsidianVault'
            ? ['vault-notes']
            : ['code'];
    }
    this.isVaultEnabled = this.hasVaultView;

    const rawActive = String(status.active_view_mode || status.active_view || '')
      .trim()
      .toLowerCase();
    if (rawActive === 'vault' || rawActive === 'vault-notes' || rawActive === 'notes') {
      this.lastGraphMode = 'vault-notes';
      if (this.viewMode !== 'ide') this.viewMode = 'vault-notes';
    } else if (rawActive === 'code') {
      this.lastGraphMode = 'code';
      if (this.viewMode !== 'ide') this.viewMode = 'code';
    }

    // Clamp graph mode to what this project actually supports
    if (this.projectType === 'PureObsidianVault') {
      this.lastGraphMode = 'vault-notes';
      if (this.viewMode === 'code') this.viewMode = 'vault-notes';
    } else if (this.projectType === 'PureCode') {
      this.lastGraphMode = 'code';
      if (this.viewMode === 'vault-notes') this.viewMode = 'code';
    }
  }

  async syncProjectStatus() {
    if (typeof window !== 'undefined' && !this.liveConnected) {
      const dual = (window as any).__AETHERSCOPE_DUAL_GRAPH__;
      if (dual) {
        this.applyProjectStatus(dual);
        return;
      }
    }
    try {
      const status = await api.getProjectStatus();
      this.applyProjectStatus(status);
    } catch {
      if (typeof window !== 'undefined') {
        const dual = (window as any).__AETHERSCOPE_DUAL_GRAPH__;
        if (dual) this.applyProjectStatus(dual);
      }
    }
  }

  resolveTargetGraphMode(): 'code' | 'vault-notes' {
    if (this.projectType === 'PureObsidianVault') return 'vault-notes';
    if (this.projectType === 'PureCode') return 'code';
    return this.lastGraphMode;
  }

  async switchToMode(
    requested: 'graph' | 'code' | 'vault' | 'vault-notes' | 'ide'
  ): Promise<{ ok: boolean; mode: 'code' | 'vault-notes' | 'ide'; message?: string }> {
    if (requested === 'ide') {
      this.viewMode = 'ide';
      api.switchViewMode('ide').catch(() => {});
      return { ok: true, mode: 'ide' };
    }

    let target: 'code' | 'vault-notes';
    if (requested === 'graph') {
      target = this.resolveTargetGraphMode();
    } else if (requested === 'vault' || requested === 'vault-notes') {
      if (!this.hasVaultView && this.liveConnected) {
        return {
          ok: false,
          mode: this.viewMode,
          message: "Aucun graphe Obsidian Vault n'est disponible pour ce projet.",
        };
      }
      target = 'vault-notes';
    } else {
      if (!this.hasCodeView && this.liveConnected) {
        return {
          ok: false,
          mode: this.viewMode,
          message: "Aucun graphe AST Code n'est disponible pour ce projet.",
        };
      }
      target = 'code';
    }

    const switchingGraphDataset = this.lastGraphMode !== target || this.graph.nodes.length === 0;

    if (!switchingGraphDataset) {
      this.viewMode = target;
      api.switchViewMode(target).catch(() => {});
      return { ok: true, mode: target };
    }

    // Standalone / offline dual-graph bundle fallback
    if (!this.liveConnected && typeof window !== 'undefined') {
      const dual = (window as any).__AETHERSCOPE_DUAL_GRAPH__;
      const key = target === 'vault-notes' ? 'vault' : 'code';
      if (dual && dual[key] && Array.isArray(dual[key].nodes)) {
        this.lastGraphMode = target;
        this.viewMode = target;
        this.setGraph(dual[key]);
        this.requestCameraFit();
        return { ok: true, mode: target };
      }
      return { ok: false, mode: this.viewMode, message: 'Graphe non disponible hors-ligne.' };
    }

    try {
      const res = await api.switchViewMode(target);
      if (res && Array.isArray(res.nodes)) {
        this.lastGraphMode = target;
        this.viewMode = target;
        this.setGraph(res);
        this.requestCameraFit();
        return { ok: true, mode: target };
      }
      if (res?.status === 'error') {
        return { ok: false, mode: this.viewMode, message: res.message || 'Mode indisponible.' };
      }
      this.lastGraphMode = target;
      this.viewMode = target;
      return { ok: true, mode: target };
    } catch (e: any) {
      return { ok: false, mode: this.viewMode, message: e?.message || 'Erreur bascule de vue.' };
    }
  }

  openInIde(filePath: string, targetLine?: number | null) {
    this.openFileInIde(filePath, targetLine);
    this.viewMode = 'ide';
    if (typeof window !== 'undefined') {
      api.switchViewMode('ide').catch(() => {});
    }
  }

  selectSymbol(symbolId: string, focusCamera = false) {
    const found = this.graph.nodes.find((n) => n.id === symbolId);
    if (found) {
      this.activeSymbol = found;
      this.selectedFolder = found.folder || found.cluster_id || null;
      if (found.file_path) {
        this.ideActiveFile = found.file_path;
        if (typeof found.line_number === 'number' && found.line_number > 0) {
          this.ideTargetLine = found.line_number;
        }
        this.openFileInIde(found.file_path, found.line_number);
      }
      this.isInspectorOpen = true;
      if (typeof window !== 'undefined' && window.innerWidth < 940) {
        this.isDocPanelOpen = false;
      }
      if (this.docMode !== 'system') {
        this.docMode = 'symbol';
      }
      if (focusCamera) {
        this.requestFocusSymbol(symbolId);
      }
    }
  }

  selectFolder(folderName: string, openDoc = false) {
    this.selectedFolder = folderName;
    this.activeSymbol = null;
    this.isInspectorOpen = true;
    if (openDoc) {
      this.docMode = 'folder';
      this.isDocPanelOpen = true;
      if (typeof window !== 'undefined' && window.innerWidth < 940) {
        this.isInspectorOpen = false;
      }
    } else {
      if (typeof window !== 'undefined' && window.innerWidth < 940) {
        this.isDocPanelOpen = false;
      }
      if (this.docMode !== 'system') {
        this.docMode = 'folder';
      }
    }
  }

  clearSelection() {
    this.activeSymbol = null;
    this.selectedFolder = null;
  }

  toggleInspector() {
    this.isInspectorOpen = !this.isInspectorOpen;
    if (this.isInspectorOpen && typeof window !== 'undefined' && window.innerWidth < 940) {
      this.isDocPanelOpen = false;
    }
  }

  toggleDocPanel() {
    if (!this.isDocPanelOpen) {
      this.docMode = this.activeSymbol ? 'symbol' : this.selectedFolder ? 'folder' : 'library';
      if (typeof window !== 'undefined' && window.innerWidth < 940) {
        this.isInspectorOpen = false;
      }
    }
    this.isDocPanelOpen = !this.isDocPanelOpen;
  }
}

export const cockpitState = new CockpitState();
