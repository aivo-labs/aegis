<template>
  <div class="flex-1 flex flex-col min-w-0 p-4 sm:p-6 lg:p-7 max-w-[1780px] mx-auto w-full space-y-4 font-sans text-slate-100">
    <!-- En-tête de la Topologie 2D Interactive -->
    <div class="p-4 sm:p-5 rounded-2xl bg-slate-900/80 border border-slate-800/90 flex flex-wrap items-center justify-between gap-4">
      <div>
        <div class="flex items-center gap-2 text-[11px] font-mono text-emerald-400 font-semibold uppercase tracking-wider mb-1">
          <AegisIcon name="layers" size="xs" />
          <span>{{ isEn ? 'INTERACTIVE 2D FLOW TOPOLOGY (ZERO-DEPENDENCY — FRUGAL SVG)' : 'TOPOLOGIE DE FLUX 2D INTERACTIVE (ZÉRO DÉPENDANCE — SVG SOBRE)' }}</span>
        </div>
        <h1 class="text-lg sm:text-xl font-bold text-white tracking-tight">
          {{ isEn
            ? 'Live Zero-Trust Network Flow — Click any node to inspect metrics, processes & events'
            : 'Graphe de Flux Zero-Trust en Direct — Cliquez sur un nœud pour ouvrir son détail' }}
        </h1>
        <p class="text-xs text-slate-400 mt-0.5">
          {{ isEn
            ? 'Drag nodes to reorganize, pan & zoom the canvas, or click any component (Internet, Gate Proxy, Servers, Egress) to open its sidepanel.'
            : 'Déplacez les nœuds à la souris, zoomez/naviguez sur le canevas, ou cliquez sur un composant (Internet, Gate Proxy, Serveurs, Egress) pour ouvrir son panneau latéral.' }}
        </p>
      </div>

      <div class="flex flex-wrap items-center gap-2 font-mono text-xs">
        <button
          type="button"
          @click="triggerDemoBurst"
          class="px-3 py-1.5 rounded-lg bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/40 text-cyan-300 font-semibold cursor-pointer transition-colors"
        >
          {{ isEn ? 'Simulate Live Flow' : 'Simuler Flux Live' }}
        </button>

        <button
          type="button"
          @click="isPaused = !isPaused"
          :class="[
            'px-3 py-1.5 rounded-lg border font-semibold cursor-pointer transition-colors',
            isPaused
              ? 'bg-amber-500/15 border-amber-500/40 text-amber-300'
              : 'bg-emerald-500/15 border-emerald-500/40 text-emerald-300'
          ]"
        >
          {{ isPaused
            ? (isEn ? 'Eco Pause (Resume)' : 'Mode Eco / Pause')
            : (isEn ? 'Live Flow ON' : 'Flux Live ON') }}
        </button>

        <button
          type="button"
          @click="refreshTopology"
          :disabled="isLoading"
          class="px-3 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-slate-200 font-semibold cursor-pointer transition-colors flex items-center gap-1.5"
        >
          <AegisIcon name="refresh" size="xs" :class="isLoading ? 'animate-spin' : ''" />
          <span>{{ isEn ? 'Refresh' : 'Actualiser' }}</span>
        </button>
      </div>
    </div>

    <!-- Espace Graphe 2D + Sidepanel Glissant -->
    <div class="flex flex-col xl:flex-row gap-4 items-stretch min-h-[580px]">
      <!-- CANEVAS INTERACTIF FAÇON XYFLOW / KEDRO-VIZ -->
      <div class="flex-1 min-w-0 rounded-2xl bg-[#070c17] border border-slate-800/90 overflow-hidden relative flex flex-col shadow-2xl">
        <!-- Barre de légende supérieure -->
        <div class="px-4 py-2.5 border-b border-slate-800/80 bg-slate-900/75 flex flex-wrap items-center justify-between gap-3 text-[11px] font-mono z-10">
          <div class="flex flex-wrap items-center gap-4">
            <span class="flex items-center gap-1.5 text-emerald-400">
              <span class="w-2.5 h-2.5 rounded-full bg-emerald-400 inline-block"></span>
              <span>{{ isEn ? 'Compliant Flow' : 'Flux Conforme' }}</span>
            </span>
            <span class="flex items-center gap-1.5 text-rose-400">
              <span class="w-2.5 h-2.5 rounded-full bg-rose-500 inline-block"></span>
              <span>{{ isEn ? 'Ingress Blocked (WAF)' : 'Attaque Bloquée (WAF)' }}</span>
            </span>
            <span class="flex items-center gap-1.5 text-amber-400">
              <span class="w-2.5 h-2.5 rounded-full bg-amber-400 inline-block"></span>
              <span>{{ isEn ? 'Egress Sinkhole (:5053)' : 'Sinkhole Egress (:5053)' }}</span>
            </span>
          </div>
          <div class="text-slate-400 tabular-nums">
            {{ isEn ? 'Shield:' : 'Bouclier :' }}
            <strong :class="protectionEnabled ? 'text-emerald-400' : 'text-rose-400'">
              {{ protectionEnabled ? 'ACTIF' : 'DÉSACTIVÉ' }}
            </strong>
            · {{ serverNodes.length }} {{ isEn ? 'server(s)' : 'serveur(s)' }}
          </div>
        </div>

        <!-- Viewport Pan / Zoom avec grille à points -->
        <div
          ref="viewportRef"
          class="relative flex-1 min-h-[500px] overflow-hidden select-none"
          :class="isPanning ? 'cursor-grabbing' : 'cursor-grab'"
          :style="dotGridStyle"
          @pointerdown="onCanvasPointerDown"
          @pointermove="onCanvasPointerMove"
          @pointerup="onCanvasPointerUp"
          @pointercancel="onCanvasPointerUp"
          @wheel.prevent="onCanvasWheel"
        >
          <!-- Scène transformée (Pan + Zoom) -->
          <div
            class="absolute top-0 left-0 origin-top-left"
            :style="{
              width: `${STAGE_W}px`,
              height: `${STAGE_H}px`,
              transform: `translate(${panX}px, ${panY}px) scale(${zoom})`
            }"
          >
            <!-- COUCHE 1 : COURBES DE BÉZIER & PAQUETS ANIMÉS EXACTS -->
            <svg
              :width="STAGE_W"
              :height="STAGE_H"
              :viewBox="`0 0 ${STAGE_W} ${STAGE_H}`"
              class="absolute inset-0 pointer-events-none overflow-visible"
            >
              <defs>
                <filter id="pktGlow" x="-50%" y="-50%" width="200%" height="200%">
                  <feGaussianBlur stdDeviation="2.5" result="blur" />
                  <feMerge>
                    <feMergeNode in="blur" />
                    <feMergeNode in="SourceGraphic" />
                  </feMerge>
                </filter>
              </defs>

              <!-- Arêtes (Courbes de Bézier cubiques façon xyflow/kedro-viz) -->
              <g v-for="edge in computedEdges" :key="edge.id">
                <!-- Halo si connecté au nœud sélectionné -->
                <path
                  v-if="edge.highlighted"
                  :d="edge.d"
                  fill="none"
                  :stroke="edge.color"
                  stroke-width="6"
                  stroke-opacity="0.16"
                />
                <!-- Ligne principale -->
                <path
                  :d="edge.d"
                  fill="none"
                  :stroke="edge.color"
                  :stroke-width="edge.highlighted ? 2.4 : 1.7"
                  :stroke-opacity="edge.highlighted ? 0.92 : 0.48"
                  stroke-linecap="round"
                />
                <!-- Ligne pointillée directionnelle subtile -->
                <path
                  :d="edge.d"
                  fill="none"
                  :stroke="edge.color"
                  stroke-width="1.2"
                  stroke-dasharray="4 8"
                  stroke-opacity="0.55"
                />
              </g>

              <!-- Ondes d'impact sur les ports d'entrée lors d'un blocage -->
              <circle
                v-if="shieldFlash && nodePositions['gate-proxy']"
                :cx="nodePositions['gate-proxy'].x"
                :cy="nodePositions['gate-proxy'].y + NODE_H / 2"
                r="18"
                fill="none"
                stroke="#f43f5e"
                stroke-width="2.5"
                opacity="0.9"
              />
              <circle
                v-if="egressFlash && nodePositions['egress-gateway']"
                :cx="nodePositions['egress-gateway'].x"
                :cy="nodePositions['egress-gateway'].y + NODE_H / 2"
                r="18"
                fill="none"
                stroke="#f59e0b"
                stroke-width="2.5"
                opacity="0.9"
              />

              <!-- Paquets animés suivant exactement la courbe de Bézier -->
              <g v-for="pkt in packets" :key="pkt.id">
                <circle
                  :cx="pkt.x"
                  :cy="pkt.y"
                  r="8"
                  :fill="pkt.color"
                  opacity="0.22"
                />
                <circle
                  :cx="pkt.x"
                  :cy="pkt.y"
                  :r="pkt.kind === 'clean' ? 4 : 4.8"
                  :fill="pkt.color"
                  stroke="#020617"
                  stroke-width="1.2"
                  filter="url(#pktGlow)"
                />
              </g>
            </svg>

            <!-- COUCHE 2 : NŒUDS 2D INTERACTIFS (DRAGGABLES & CLIQUABLES) -->
            <div
              v-for="node in graphNodes"
              :key="node.id"
              :style="{
                left: `${node.x}px`,
                top: `${node.y}px`,
                width: `${NODE_W}px`,
                minHeight: `${NODE_H}px`
              }"
              :class="[
                'absolute rounded-xl border bg-slate-900/95 backdrop-blur-sm transition-shadow cursor-pointer font-mono text-xs',
                selectedNodeId === node.id
                  ? 'border-cyan-400 ring-2 ring-cyan-400/30 shadow-xl shadow-cyan-950/50 z-20'
                  : nodeBorderClass(node)
              ]"
              @pointerdown.stop="onNodePointerDown($event, node.id)"
            >
              <!-- Handle d'entrée (gauche) -->
              <span
                v-if="node.hasInput"
                class="w-3 h-3 rounded-full bg-slate-950 border-2 absolute -left-1.5 top-1/2 -translate-y-1/2"
                :class="nodeHandleClass(node)"
              ></span>

              <!-- Handle de sortie (droite) -->
              <span
                v-if="node.hasOutput"
                class="w-3 h-3 rounded-full bg-slate-950 border-2 absolute -right-1.5 top-1/2 -translate-y-1/2"
                :class="nodeHandleClass(node)"
              ></span>

              <!-- En-tête de la carte nœud -->
              <div class="px-3 py-2 border-b border-slate-800/90 flex items-center justify-between gap-2">
                <div class="flex items-center gap-2 min-w-0">
                  <!-- Icône SVG dédiée par type de composant -->
                  <div class="w-7 h-7 rounded-lg flex items-center justify-center shrink-0 border" :class="nodeIconBoxClass(node)">
                    <!-- Globe (Internet) -->
                    <svg v-if="node.kind === 'internet'" class="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8">
                      <circle cx="12" cy="12" r="9" />
                      <ellipse cx="12" cy="12" rx="4" ry="9" />
                      <path d="M3 12h18" />
                    </svg>
                    <!-- Shield (Gate Proxy) -->
                    <svg v-else-if="node.kind === 'gate-proxy'" class="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8">
                      <path d="M12 3l7 3v5c0 5-3.2 8.7-7 10-3.8-1.3-7-5-7-10V6l7-3z" />
                      <path d="M9.5 12l1.8 1.8 3.5-3.8" />
                    </svg>
                    <!-- Egress Funnel / Sinkhole -->
                    <svg v-else-if="node.kind === 'egress-gateway'" class="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8">
                      <path d="M4 5h16l-6 7v6l-4 2v-8L4 5z" />
                    </svg>
                    <!-- Server Rack (Serveur) -->
                    <svg v-else class="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8">
                      <rect x="3" y="4" width="18" height="6" rx="1.5" />
                      <rect x="3" y="14" width="18" height="6" rx="1.5" />
                      <circle cx="7" cy="7" r="1" fill="currentColor" />
                      <circle cx="7" cy="17" r="1" fill="currentColor" />
                      <path d="M11 7h6M11 17h6" />
                    </svg>
                  </div>

                  <div class="min-w-0">
                    <div class="text-[9px] uppercase tracking-wider font-bold" :class="nodeBadgeTextClass(node)">
                      {{ node.tag }}
                    </div>
                    <div class="text-white font-bold text-xs truncate" :title="node.title">
                      {{ node.title }}
                    </div>
                  </div>
                </div>

                <span
                  class="w-2 h-2 rounded-full shrink-0"
                  :class="nodeStatusDotClass(node)"
                ></span>
              </div>

              <!-- Corps de la carte : 2 métriques clés en direct -->
              <div class="px-3 py-2.5 flex items-center justify-between gap-2 text-[11px] tabular-nums">
                <span class="text-slate-300 truncate">{{ node.metricLeft }}</span>
                <span class="font-bold shrink-0" :class="node.metricRightClass || 'text-white'">
                  {{ node.metricRight }}
                </span>
              </div>
            </div>
          </div>

          <!-- Barre de contrôles flottante bas-gauche (style xyflow) -->
          <div
            class="absolute bottom-3 left-3 z-20 flex items-center gap-1 p-1 rounded-xl bg-slate-900/90 border border-slate-800 backdrop-blur-md font-mono text-[11px] shadow-lg"
            @pointerdown.stop
          >
            <button
              type="button"
              @click="adjustZoom(-0.12)"
              class="w-7 h-7 rounded-lg hover:bg-slate-800 text-slate-300 hover:text-white cursor-pointer font-bold"
              title="Zoom -"
            >
              −
            </button>
            <span class="px-2 text-slate-400 tabular-nums">{{ Math.round(zoom * 100) }}%</span>
            <button
              type="button"
              @click="adjustZoom(0.12)"
              class="w-7 h-7 rounded-lg hover:bg-slate-800 text-slate-300 hover:text-white cursor-pointer font-bold"
              title="Zoom +"
            >
              +
            </button>
            <span class="w-px h-4 bg-slate-800 mx-0.5"></span>
            <button
              type="button"
              @click="resetView"
              class="px-2.5 h-7 rounded-lg hover:bg-slate-800 text-slate-300 hover:text-white cursor-pointer text-[10px] font-semibold"
              :title="isEn ? 'Reset layout & zoom' : 'Recentrer la vue'"
            >
              {{ isEn ? 'Fit View' : 'Recentrer' }}
            </button>
          </div>
        </div>

        <!-- Barre d'état bas du canevas -->
        <div class="px-4 py-2 border-t border-slate-800/80 bg-slate-900/70 flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-slate-400">
          <span class="truncate">
            {{ lastPacketLabel || (isEn ? 'Click any node to open its sidepanel · Drag nodes to arrange' : 'Cliquez sur un nœud pour ouvrir son sidepanel · Glissez un nœud pour le déplacer') }}
          </span>
          <span class="text-slate-500">
            {{ isEn ? 'Bézier exact tracking · Auto-pause in background' : 'Suivi Bézier exact · Pause auto en arrière-plan' }}
          </span>
        </div>
      </div>

      <!-- SIDEPANEL GLISSANT D'INSPECTION DU NŒUD SÉLECTIONNÉ -->
      <TopologyNodeInspector
        :node="selectedInspectorNode"
        :topProcesses="selectedServerTopProcs"
        :events="selectedNodeEvents"
        :isEn="isEn"
        @close="selectedNodeId = ''"
        @switch-nav="(nav) => $emit('switch-nav', nav)"
      />
    </div>
  </div>
</template>

<script setup lang="ts">
import { ref, computed, onMounted, onUnmounted } from 'vue';
import AegisIcon from './AegisIcon.vue';
import TopologyNodeInspector, {
  type TopologyInspectorNode,
  type TopologyEventItem,
} from './TopologyNodeInspector.vue';
import { useI18n } from '../../composables/useI18n';
import { telemetryApi, type NodeEnergy, type ProcessEnergy } from '../../services/api/telemetryApi';
import { auditApi, type ServerPostureReport } from '../../services/api/auditApi';
import { apiRequest } from '../../services/api/client';

const props = withDefaults(defineProps<{
  protectionEnabled?: boolean;
}>(), {
  protectionEnabled: true,
});

defineEmits<{
  (e: 'switch-nav', nav: string): void;
}>();

const { locale } = useI18n();
const isEn = computed(() => locale.value === 'en');

const STAGE_W = 1120;
const STAGE_H = 560;
const NODE_W = 224;
const NODE_H = 104;

interface Pt {
  x: number;
  y: number;
}

interface ServerNodeData {
  node_id: string;
  hostname: string;
  ip: string;
  provider: string;
  os_info: string;
  avg_watts: number;
  memory_used_mb: number;
  process_count: number;
  health_score: number;
  posture_status: 'UP_TO_DATE' | 'UPDATES_RECOMMENDED' | 'ACTION_REQUIRED';
  updates_required: ServerPostureReport['updates_required'];
}

interface GraphNode {
  id: string;
  kind: 'internet' | 'gate-proxy' | 'server' | 'egress-gateway';
  tag: string;
  title: string;
  metricLeft: string;
  metricRight: string;
  metricRightClass?: string;
  status: 'healthy' | 'warning' | 'critical';
  hasInput: boolean;
  hasOutput: boolean;
  x: number;
  y: number;
}

interface EdgeSpec {
  id: string;
  source: string;
  target: string;
  color: string;
}

interface ComputedEdge extends EdgeSpec {
  p0: Pt;
  p1: Pt;
  p2: Pt;
  p3: Pt;
  d: string;
  highlighted: boolean;
}

interface AnimatedPacket {
  id: number;
  kind: 'clean' | 'ingress_block' | 'egress_block';
  color: string;
  edgeId: string;
  nextEdgeId?: string;
  progress: number;
  speed: number;
  x: number;
  y: number;
}

const viewportRef = ref<HTMLElement | null>(null);
const isLoading = ref(false);
const isPaused = ref(false);
const serverNodes = ref<ServerNodeData[]>([]);
const allProcesses = ref<ProcessEnergy[]>([]);
const recentEvents = ref<TopologyEventItem[]>([]);
const selectedNodeId = ref<string>('');
const packets = ref<AnimatedPacket[]>([]);
const shieldFlash = ref(false);
const egressFlash = ref(false);
const lastPacketLabel = ref('');

const summary = ref({
  ingressTotal: 0,
  ingressBlocked: 0,
  egressBlocked: 0,
  cleanPct: 100,
  avgLatencyMs: 0.45,
});

// État Pan / Zoom & Positions des nœuds (draggables façon xyflow)
const panX = ref(16);
const panY = ref(12);
const zoom = ref(0.92);
const isPanning = ref(false);
const nodePositions = ref<Record<string, Pt>>({
  internet: { x: 40, y: 215 },
  'gate-proxy': { x: 315, y: 215 },
  'egress-gateway': { x: 860, y: 215 },
});

let dragMode: 'none' | 'pan' | 'node' = 'none';
let dragNodeId = '';
let pointerStart: Pt = { x: 0, y: 0 };
let originStart: Pt = { x: 0, y: 0 };
let pointerMoved = false;

let pktSeq = 1;
let animFrameId: number | null = null;
let ambientTimer: ReturnType<typeof setInterval> | null = null;
let eventSource: EventSource | null = null;

const dotGridStyle = computed(() => {
  const step = Math.max(12, Math.round(24 * zoom.value));
  return {
    backgroundImage: 'radial-gradient(circle, rgba(148, 163, 184, 0.22) 1px, transparent 1px)',
    backgroundSize: `${step}px ${step}px`,
    backgroundPosition: `${panX.value}px ${panY.value}px`,
  };
});

function ensureServerPositions(servers: ServerNodeData[]) {
  const count = Math.max(1, servers.length);
  const gapY = 132;
  const totalHeight = (count - 1) * gapY + NODE_H;
  const startY = Math.max(36, Math.round((STAGE_H - totalHeight) / 2));

  servers.forEach((srv, idx) => {
    if (!nodePositions.value[srv.node_id]) {
      nodePositions.value[srv.node_id] = {
        x: 590,
        y: startY + idx * gapY,
      };
    }
  });
}

function resetView() {
  panX.value = 16;
  panY.value = 12;
  zoom.value = 0.92;
  nodePositions.value = {
    internet: { x: 40, y: 215 },
    'gate-proxy': { x: 315, y: 215 },
    'egress-gateway': { x: 860, y: 215 },
  };
  ensureServerPositions(serverNodes.value);
}

function adjustZoom(delta: number) {
  zoom.value = Math.min(1.45, Math.max(0.55, Number((zoom.value + delta).toFixed(2))));
}

function onCanvasWheel(e: WheelEvent) {
  const delta = e.deltaY < 0 ? 0.08 : -0.08;
  adjustZoom(delta);
}

function onCanvasPointerDown(e: PointerEvent) {
  dragMode = 'pan';
  isPanning.value = true;
  pointerMoved = false;
  pointerStart = { x: e.clientX, y: e.clientY };
  originStart = { x: panX.value, y: panY.value };
}

function onNodePointerDown(e: PointerEvent, nodeId: string) {
  dragMode = 'node';
  dragNodeId = nodeId;
  pointerMoved = false;
  pointerStart = { x: e.clientX, y: e.clientY };
  const cur = nodePositions.value[nodeId] || { x: 0, y: 0 };
  originStart = { x: cur.x, y: cur.y };
}

function onCanvasPointerMove(e: PointerEvent) {
  if (dragMode === 'none') return;
  const dx = e.clientX - pointerStart.x;
  const dy = e.clientY - pointerStart.y;
  if (Math.abs(dx) > 4 || Math.abs(dy) > 4) {
    pointerMoved = true;
  }

  if (dragMode === 'pan') {
    panX.value = originStart.x + dx;
    panY.value = originStart.y + dy;
  } else if (dragMode === 'node' && dragNodeId) {
    nodePositions.value[dragNodeId] = {
      x: Math.round(originStart.x + dx / zoom.value),
      y: Math.round(originStart.y + dy / zoom.value),
    };
  }
}

function onCanvasPointerUp() {
  if (dragMode === 'node' && !pointerMoved && dragNodeId) {
    selectedNodeId.value = selectedNodeId.value === dragNodeId ? '' : dragNodeId;
  } else if (dragMode === 'pan' && !pointerMoved) {
    selectedNodeId.value = '';
  }
  dragMode = 'none';
  dragNodeId = '';
  isPanning.value = false;
}

// Liste unifiée des nœuds 2D du graphe
const graphNodes = computed<GraphNode[]>(() => {
  const list: GraphNode[] = [
    {
      id: 'internet',
      kind: 'internet',
      tag: 'WAN / Externe',
      title: 'Internet & Clients',
      metricLeft: `${summary.value.ingressTotal} req/24h`,
      metricRight: `${summary.value.cleanPct}% sain`,
      metricRightClass: 'text-sky-300',
      status: 'healthy',
      hasInput: false,
      hasOutput: true,
      x: nodePositions.value.internet?.x ?? 40,
      y: nodePositions.value.internet?.y ?? 215,
    },
    {
      id: 'gate-proxy',
      kind: 'gate-proxy',
      tag: 'Ingress PEP / WAF',
      title: 'Aegis Gate Proxy',
      metricLeft: `${summary.value.ingressBlocked} bloquées`,
      metricRight: props.protectionEnabled ? 'ACTIF' : 'OFF',
      metricRightClass: props.protectionEnabled ? 'text-emerald-400' : 'text-rose-400',
      status: props.protectionEnabled ? 'healthy' : 'critical',
      hasInput: true,
      hasOutput: true,
      x: nodePositions.value['gate-proxy']?.x ?? 315,
      y: nodePositions.value['gate-proxy']?.y ?? 215,
    },
  ];

  for (const srv of serverNodes.value) {
    const pos = nodePositions.value[srv.node_id] || { x: 590, y: 215 };
    list.push({
      id: srv.node_id,
      kind: 'server',
      tag: srv.ip || 'Serveur',
      title: srv.hostname,
      metricLeft: `${srv.process_count} proc. · ${srv.updates_required.length} MàJ`,
      metricRight: `${srv.avg_watts.toFixed(1)} W`,
      metricRightClass: 'text-amber-400',
      status:
        srv.posture_status === 'ACTION_REQUIRED'
          ? 'critical'
          : srv.posture_status === 'UPDATES_RECOMMENDED'
            ? 'warning'
            : 'healthy',
      hasInput: true,
      hasOutput: true,
      x: pos.x,
      y: pos.y,
    });
  }

  list.push({
    id: 'egress-gateway',
    kind: 'egress-gateway',
    tag: 'Egress :5053',
    title: 'Egress DNS Sinkhole',
    metricLeft: 'OAST / DGA / C2',
    metricRight: `${summary.value.egressBlocked} bloquées`,
    metricRightClass: 'text-amber-400',
    status: 'warning',
    hasInput: true,
    hasOutput: false,
    x: nodePositions.value['egress-gateway']?.x ?? 860,
    y: nodePositions.value['egress-gateway']?.y ?? 215,
  });

  return list;
});

// Arêtes Bézier cubiques exactes (source right-handle -> target left-handle)
const computedEdges = computed<ComputedEdge[]>(() => {
  const posMap = new Map<string, GraphNode>();
  for (const n of graphNodes.value) {
    posMap.set(n.id, n);
  }

  const specs: EdgeSpec[] = [
    {
      id: 'internet->gate-proxy',
      source: 'internet',
      target: 'gate-proxy',
      color: '#38bdf8',
    },
  ];

  for (const srv of serverNodes.value) {
    specs.push({
      id: `gate-proxy->${srv.node_id}`,
      source: 'gate-proxy',
      target: srv.node_id,
      color: '#10b981',
    });
    specs.push({
      id: `${srv.node_id}->egress-gateway`,
      source: srv.node_id,
      target: 'egress-gateway',
      color: '#f59e0b',
    });
  }

  return specs
    .map(spec => {
      const src = posMap.get(spec.source);
      const tgt = posMap.get(spec.target);
      if (!src || !tgt) return null;

      const p0: Pt = { x: src.x + NODE_W, y: src.y + NODE_H / 2 };
      const p3: Pt = { x: tgt.x, y: tgt.y + NODE_H / 2 };
      const dx = Math.max(55, Math.abs(p3.x - p0.x) * 0.48);
      const p1: Pt = { x: p0.x + dx, y: p0.y };
      const p2: Pt = { x: p3.x - dx, y: p3.y };
      const d = `M ${p0.x} ${p0.y} C ${p1.x} ${p1.y}, ${p2.x} ${p2.y}, ${p3.x} ${p3.y}`;

      const highlighted =
        selectedNodeId.value !== '' &&
        (spec.source === selectedNodeId.value || spec.target === selectedNodeId.value);

      return { ...spec, p0, p1, p2, p3, d, highlighted };
    })
    .filter((e): e is ComputedEdge => e !== null);
});

const edgeById = computed(() => {
  const map = new Map<string, ComputedEdge>();
  for (const e of computedEdges.value) {
    map.set(e.id, e);
  }
  return map;
});

function evalCubicBezier(t: number, p0: Pt, p1: Pt, p2: Pt, p3: Pt): Pt {
  const u = 1 - t;
  const tt = t * t;
  const uu = u * u;
  const uuu = uu * u;
  const ttt = tt * t;
  return {
    x: uuu * p0.x + 3 * uu * t * p1.x + 3 * u * tt * p2.x + ttt * p3.x,
    y: uuu * p0.y + 3 * uu * t * p1.y + 3 * u * tt * p2.y + ttt * p3.y,
  };
}

// Données riches pour le Sidepanel selon le nœud cliqué
const selectedInspectorNode = computed<TopologyInspectorNode | null>(() => {
  const id = selectedNodeId.value;
  if (!id) return null;

  if (id === 'internet') {
    return {
      id,
      kind: 'internet',
      title: 'Internet / Trafic WAN',
      subtitle: 'Surface d’exposition publique & clients entrants',
      status: 'healthy',
      kpis: [
        { label: 'Requêtes (24h)', value: String(summary.value.ingressTotal), colorClass: 'text-sky-300' },
        { label: 'Trafic Conforme', value: `${summary.value.cleanPct}%`, colorClass: 'text-emerald-400' },
        { label: 'Attaques Bloquées', value: String(summary.value.ingressBlocked), colorClass: 'text-rose-400' },
        { label: 'Latence Edge', value: `${summary.value.avgLatencyMs} ms`, colorClass: 'text-cyan-300' },
      ],
    };
  }

  if (id === 'gate-proxy') {
    return {
      id,
      kind: 'gate-proxy',
      title: 'Aegis Gate Proxy (PEP)',
      subtitle: 'WAF L7, Virtual Patching & Bouclier Anti-Artex',
      status: props.protectionEnabled ? 'healthy' : 'critical',
      kpis: [
        {
          label: 'État du Bouclier',
          value: props.protectionEnabled ? 'ACTIF' : 'DÉSACTIVÉ',
          colorClass: props.protectionEnabled ? 'text-emerald-400' : 'text-rose-400',
        },
        { label: 'Attaques Neutralisées', value: String(summary.value.ingressBlocked), colorClass: 'text-rose-400' },
        { label: 'Latence Inspection', value: `${summary.value.avgLatencyMs} ms`, colorClass: 'text-cyan-300' },
        { label: 'Serveurs Protégés', value: String(serverNodes.value.length), colorClass: 'text-white' },
      ],
      meta: [
        { label: 'Protection', value: 'PHP2Shell 413 · Anti-Artex · Auto-Jail' },
        { label: 'Session Auth', value: 'Pure BFF AES-256-GCM (Context-Binding)' },
      ],
    };
  }

  if (id === 'egress-gateway') {
    return {
      id,
      kind: 'egress-gateway',
      title: 'Aegis Egress Gateway',
      subtitle: 'Sinkhole DNS (:5053), Anti-DGA & Anti-OAST',
      status: 'warning',
      kpis: [
        { label: 'Exfiltrations Bloquées', value: String(summary.value.egressBlocked), colorClass: 'text-amber-400' },
        { label: 'Sinkhole DNS', value: '0.0.0.0', sub: 'Port UDP/TCP 5053', colorClass: 'text-cyan-300' },
      ],
      meta: [
        { label: 'Confinement', value: 'Allowlist DNS-to-IP (TTL 60s)' },
        { label: 'Anti-Callback', value: 'OAST (interact.sh), LOTC & Entropie DGA' },
      ],
    };
  }

  const srv = serverNodes.value.find(s => s.node_id === id);
  if (!srv) return null;
  return {
    id: srv.node_id,
    kind: 'server',
    title: srv.hostname,
    subtitle: `${srv.ip} · ${srv.provider}`,
    status:
      srv.posture_status === 'ACTION_REQUIRED'
        ? 'critical'
        : srv.posture_status === 'UPDATES_RECOMMENDED'
          ? 'warning'
          : 'healthy',
    kpis: [
      { label: 'Puissance RAPL', value: `${srv.avg_watts.toFixed(2)} W`, colorClass: 'text-amber-400' },
      { label: 'Processus Actifs', value: `${srv.process_count}`, sub: srv.memory_used_mb ? `${srv.memory_used_mb} Mo RAM` : undefined, colorClass: 'text-cyan-300' },
      { label: 'Score Santé', value: `${srv.health_score}/100`, colorClass: srv.health_score >= 85 ? 'text-emerald-400' : 'text-amber-400' },
      { label: 'Mises à jour CERT-FR', value: String(srv.updates_required.length), colorClass: srv.updates_required.length > 0 ? 'text-amber-300' : 'text-emerald-400' },
    ],
    meta: [
      { label: 'IP', value: srv.ip },
      { label: 'OS / Noyau', value: srv.os_info },
    ],
    updates: srv.updates_required,
  };
});

const selectedServerTopProcs = computed(() => {
  const id = selectedNodeId.value;
  if (!id || id === 'internet' || id === 'gate-proxy' || id === 'egress-gateway') return [];
  const srv = serverNodes.value.find(s => s.node_id === id);
  if (!srv) return [];
  return allProcesses.value
    .filter(p => p.node_id === srv.node_id || p.hostname === srv.hostname)
    .slice(0, 5);
});

const selectedNodeEvents = computed(() => {
  const id = selectedNodeId.value;
  if (!id) return [];
  if (id === 'egress-gateway') {
    return recentEvents.value.filter(e => e.direction === 'egress');
  }
  if (id === 'gate-proxy' || id === 'internet') {
    return recentEvents.value.filter(e => e.direction !== 'egress');
  }
  return recentEvents.value.slice(0, 6);
});

// Styles helpers par type de nœud
function nodeBorderClass(node: GraphNode): string {
  if (node.status === 'critical') return 'border-rose-500/60 hover:border-rose-400';
  if (node.kind === 'gate-proxy') return 'border-emerald-500/50 hover:border-emerald-400';
  if (node.kind === 'egress-gateway') return 'border-amber-500/50 hover:border-amber-400';
  return 'border-slate-700/90 hover:border-slate-500';
}

function nodeHandleClass(node: GraphNode): string {
  if (node.kind === 'gate-proxy') return 'border-emerald-400';
  if (node.kind === 'egress-gateway') return 'border-amber-400';
  if (node.kind === 'internet') return 'border-sky-400';
  return 'border-cyan-400';
}

function nodeIconBoxClass(node: GraphNode): string {
  if (node.kind === 'internet') return 'bg-sky-500/15 border-sky-500/30 text-sky-300';
  if (node.kind === 'gate-proxy') return 'bg-emerald-500/15 border-emerald-500/30 text-emerald-300';
  if (node.kind === 'egress-gateway') return 'bg-amber-500/15 border-amber-500/30 text-amber-300';
  return 'bg-cyan-500/15 border-cyan-500/30 text-cyan-300';
}

function nodeBadgeTextClass(node: GraphNode): string {
  if (node.kind === 'internet') return 'text-sky-400';
  if (node.kind === 'gate-proxy') return 'text-emerald-400';
  if (node.kind === 'egress-gateway') return 'text-amber-400';
  return 'text-cyan-400';
}

function nodeStatusDotClass(node: GraphNode): string {
  if (node.status === 'critical') return 'bg-rose-400';
  if (node.status === 'warning') return 'bg-amber-400';
  return 'bg-emerald-400';
}

// Émission de paquets strictement liés aux arêtes Bézier
function spawnPacket(kind: 'clean' | 'ingress_block' | 'egress_block', label?: string) {
  if (isPaused.value || document.visibilityState === 'hidden') return;
  if (packets.value.length > 24) return;

  const servers = serverNodes.value;
  const pickSrv = servers[Math.floor(Math.random() * Math.max(1, servers.length))];

  let edgeId = 'internet->gate-proxy';
  let nextEdgeId: string | undefined;
  let color = '#10b981';
  let speed = 0.022;

  if (kind === 'ingress_block') {
    edgeId = 'internet->gate-proxy';
    color = '#f43f5e';
    speed = 0.026;
  } else if (kind === 'egress_block' && pickSrv) {
    edgeId = `${pickSrv.node_id}->egress-gateway`;
    color = '#f59e0b';
    speed = 0.022;
  } else if (kind === 'clean') {
    edgeId = 'internet->gate-proxy';
    nextEdgeId = pickSrv ? `gate-proxy->${pickSrv.node_id}` : undefined;
    color = '#10b981';
    speed = 0.024;
  }

  const edge = edgeById.value.get(edgeId);
  if (!edge) return;

  packets.value.push({
    id: pktSeq++,
    kind,
    color,
    edgeId,
    nextEdgeId,
    progress: 0,
    speed,
    x: edge.p0.x,
    y: edge.p0.y,
  });

  if (label) {
    lastPacketLabel.value = label;
  }
}

function triggerDemoBurst() {
  isPaused.value = false;
  spawnPacket('clean', '200 OK · Requête API légitime acheminée Internet → Gate Proxy → Serveur');
  setTimeout(() => spawnPacket('ingress_block', '403 BLOCK · Tentative SQLi / PHP2Shell stoppée sur Gate Proxy'), 360);
  setTimeout(() => spawnPacket('egress_block', 'SINKHOLE 0.0.0.0 · Callback C2 / OAST bloqué sur Egress :5053'), 760);
}

function stepAnimation() {
  if (!isPaused.value && document.visibilityState !== 'hidden' && packets.value.length > 0) {
    const next: AnimatedPacket[] = [];
    for (const p of packets.value) {
      const edge = edgeById.value.get(p.edgeId);
      if (!edge) continue;

      p.progress += p.speed;
      if (p.progress >= 1) {
        if (p.nextEdgeId && edgeById.value.has(p.nextEdgeId)) {
          p.edgeId = p.nextEdgeId;
          p.nextEdgeId = undefined;
          p.progress = 0;
          const nextEdge = edgeById.value.get(p.edgeId)!;
          p.x = nextEdge.p0.x;
          p.y = nextEdge.p0.y;
          next.push(p);
          continue;
        }
        if (p.kind === 'ingress_block') {
          shieldFlash.value = true;
          setTimeout(() => { shieldFlash.value = false; }, 260);
        } else if (p.kind === 'egress_block') {
          egressFlash.value = true;
          setTimeout(() => { egressFlash.value = false; }, 260);
        }
        continue;
      }

      const pt = evalCubicBezier(p.progress, edge.p0, edge.p1, edge.p2, edge.p3);
      p.x = pt.x;
      p.y = pt.y;
      next.push(p);
    }
    packets.value = next;
  }
  animFrameId = requestAnimationFrame(stepAnimation);
}

async function refreshTopology() {
  isLoading.value = true;
  try {
    const [energyRes, postureRes, summaryRes, triageRes] = await Promise.all([
      telemetryApi.getEnergyTelemetry({ range: '1h' }),
      auditApi.getServersPosture(),
      telemetryApi.getSummary(),
      apiRequest<{ events?: TopologyEventItem[]; threats?: TopologyEventItem[] }>('/api/v1/dashboard/triage?include_compliant=true', { method: 'GET' }),
    ]);

    const energyNodes: NodeEnergy[] = energyRes.ok && energyRes.data?.nodes ? energyRes.data.nodes : [];
    allProcesses.value = energyRes.ok && energyRes.data?.processes ? energyRes.data.processes : [];
    const postureServers: ServerPostureReport[] = postureRes.ok && postureRes.data?.servers ? postureRes.data.servers : [];

    if (triageRes.ok && triageRes.data) {
      recentEvents.value = triageRes.data.events || triageRes.data.threats || [];
    }

    const trafficData = summaryRes.ok && summaryRes.data ? (summaryRes.data as any).traffic : null;
    if (trafficData) {
      summary.value = {
        ingressTotal: trafficData.ingress_total || trafficData.total_requests_24h || 0,
        ingressBlocked: trafficData.ingress_blocked || trafficData.blocked_threats_total || 0,
        egressBlocked: trafficData.egress_blocked || 0,
        cleanPct: trafficData.clean_traffic_pct ?? 100,
        avgLatencyMs: trafficData.avg_latency_ms ?? 0.45,
      };
    }

    const postureByHost = new Map<string, ServerPostureReport>();
    for (const ps of postureServers) {
      postureByHost.set(ps.hostname, ps);
      postureByHost.set(ps.node_id, ps);
    }

    const merged: ServerNodeData[] = [];
    const seen = new Set<string>();
    for (const n of energyNodes) {
      if (n.hostname === 'test-host' || n.hostname === 'test-node') continue;
      if (seen.has(n.hostname)) continue;
      seen.add(n.hostname);
      const ps = postureByHost.get(n.id) || postureByHost.get(n.hostname);
      merged.push({
        node_id: n.id,
        hostname: n.hostname,
        ip: n.ip,
        provider: n.provider,
        os_info: ps?.os_info || n.os_info,
        avg_watts: Number(n.avg_watts) || 0,
        memory_used_mb: Number(n.memory_used_mb) || 0,
        process_count: Number(n.process_count) || 0,
        health_score: ps?.health_score ?? 92,
        posture_status: ps?.posture_status || 'UP_TO_DATE',
        updates_required: ps?.updates_required || [],
      });
    }

    serverNodes.value = merged;
    ensureServerPositions(merged);
  } finally {
    isLoading.value = false;
  }
}

function connectLiveStream() {
  try {
    eventSource = new EventSource('/api/v1/dashboard/stream');
    eventSource.onmessage = (evt) => {
      try {
        const data = JSON.parse(evt.data);
        recentEvents.value = [data, ...recentEvents.value].slice(0, 30);
        if (data.direction === 'egress' || data.action === 'BLOCK') {
          spawnPacket('egress_block', `EGRESS BLOCK · ${data.fqdn || data.target || 'C2/DGA'} -> Sinkhole 0.0.0.0`);
        } else if (data.decision === 'BLOCK') {
          spawnPacket('ingress_block', `WAF BLOCK · ${data.threat_type || 'Attaque'} (${data.client_ip || ''})`);
        } else {
          spawnPacket('clean', `200 OK · Flux conforme acheminé via Gate Proxy`);
        }
      } catch {
        // Ignorer keepalive SSE
      }
    };
  } catch {
    // Fallback silencieux
  }
}

onMounted(() => {
  refreshTopology();
  connectLiveStream();
  animFrameId = requestAnimationFrame(stepAnimation);
  ambientTimer = setInterval(() => {
    spawnPacket('clean');
  }, 2400);
});

onUnmounted(() => {
  if (animFrameId !== null) cancelAnimationFrame(animFrameId);
  if (ambientTimer) clearInterval(ambientTimer);
  if (eventSource) eventSource.close();
});
</script>
