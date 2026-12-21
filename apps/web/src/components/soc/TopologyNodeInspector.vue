<template>
  <transition
    enter-active-class="transition duration-200 ease-out"
    enter-from-class="translate-x-full opacity-0"
    enter-to-class="translate-x-0 opacity-100"
    leave-active-class="transition duration-150 ease-in"
    leave-from-class="translate-x-0 opacity-100"
    leave-to-class="translate-x-full opacity-0"
  >
    <aside
      v-if="node"
      class="w-full xl:w-[390px] shrink-0 rounded-2xl bg-slate-900/95 border border-slate-700/80 shadow-2xl flex flex-col max-h-[680px] overflow-hidden font-mono text-xs"
    >
      <!-- En-tête du Sidepanel -->
      <div class="p-4 border-b border-slate-800 flex items-start justify-between gap-3 bg-slate-950/70">
        <div class="min-w-0">
          <div class="flex items-center gap-2 text-[10px] uppercase tracking-wider font-bold" :class="accentTextClass">
            <span class="w-2 h-2 rounded-full" :class="accentDotClass"></span>
            <span>{{ nodeTypeLabel }}</span>
          </div>
          <h2 class="text-sm font-bold text-white mt-1 truncate">{{ node.title }}</h2>
          <p class="text-[11px] text-slate-400 truncate mt-0.5">{{ node.subtitle }}</p>
        </div>

        <button
          type="button"
          @click="$emit('close')"
          class="w-7 h-7 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-400 hover:text-white flex items-center justify-center cursor-pointer transition-colors shrink-0"
          :title="isEn ? 'Close panel' : 'Fermer le panneau'"
        >
          ×
        </button>
      </div>

      <!-- Corps défilant -->
      <div class="p-4 overflow-y-auto space-y-4 flex-1">
        <!-- 1. KPIs du nœud -->
        <div class="grid grid-cols-2 gap-2.5 tabular-nums">
          <div
            v-for="kpi in node.kpis"
            :key="kpi.label"
            class="p-3 rounded-xl bg-slate-950/90 border border-slate-800"
          >
            <div class="text-[10px] text-slate-400 truncate">{{ kpi.label }}</div>
            <div class="text-base font-bold mt-0.5 truncate" :class="kpi.colorClass || 'text-white'">
              {{ kpi.value }}
            </div>
            <div v-if="kpi.sub" class="text-[10px] text-slate-500 truncate mt-0.5">{{ kpi.sub }}</div>
          </div>
        </div>

        <!-- 2. Métadonnées techniques -->
        <div v-if="node.meta && node.meta.length > 0" class="p-3 rounded-xl bg-slate-950/70 border border-slate-800/80 space-y-1.5 text-[11px]">
          <div v-for="m in node.meta" :key="m.label" class="flex items-center justify-between gap-2">
            <span class="text-slate-500 shrink-0">{{ m.label }} :</span>
            <span class="text-slate-200 truncate text-right" :title="m.value">{{ m.value }}</span>
          </div>
        </div>

        <!-- 3. Section Spécifique Serveur : Top Processus Actifs -->
        <div v-if="node.kind === 'server'" class="space-y-2">
          <div class="flex items-center justify-between text-[11px] font-bold text-slate-200">
            <span>{{ isEn ? 'Top Active Processes (RAPL)' : 'Top Processus Actifs (RAPL)' }}</span>
            <span class="text-[10px] text-cyan-400">{{ topProcesses.length }} affichés</span>
          </div>
          <div v-if="topProcesses.length === 0" class="p-2.5 rounded-lg bg-slate-950/60 border border-slate-800 text-[11px] text-slate-500 italic">
            {{ isEn ? 'No process snapshot available for this node yet.' : 'Aucun snapshot de processus reçu pour ce nœud.' }}
          </div>
          <div v-else class="space-y-1.5">
            <div
              v-for="proc in topProcesses"
              :key="`${proc.pid}-${proc.name}`"
              class="px-2.5 py-2 rounded-lg bg-slate-950 border border-slate-800/80 flex items-center justify-between gap-2 text-[11px] tabular-nums"
            >
              <div class="min-w-0">
                <div class="text-white font-semibold truncate" :title="proc.cmdline">{{ proc.name }}</div>
                <div class="text-[10px] text-slate-500 truncate">PID {{ proc.pid }} · {{ proc.namespace }}</div>
              </div>
              <div class="text-right shrink-0">
                <div class="text-amber-400 font-bold">{{ proc.watts.toFixed(2) }} W</div>
                <div class="text-[10px] text-slate-400">{{ proc.memory_mb.toFixed(0) }} Mo · {{ proc.cpu_pct.toFixed(1) }}%</div>
              </div>
            </div>
          </div>
        </div>

        <!-- 4. Section Spécifique Serveur : Mises à jour CERT-FR -->
        <div v-if="node.kind === 'server'" class="space-y-2">
          <div class="flex items-center justify-between text-[11px] font-bold text-slate-200">
            <span>{{ isEn ? 'Pending CERT-FR Updates' : 'Mises à Jour CERT-FR' }}</span>
            <span :class="(node.updates?.length || 0) > 0 ? 'text-amber-300' : 'text-emerald-400'">
              {{ node.updates?.length || 0 }}
            </span>
          </div>
          <div v-if="!node.updates || node.updates.length === 0" class="p-2.5 rounded-lg bg-emerald-950/20 border border-emerald-500/30 text-emerald-300 text-[11px]">
            {{ isEn ? 'All detected components are up to date.' : 'Aucune mise à jour critique en attente.' }}
          </div>
          <div v-else class="space-y-1.5 max-h-[150px] overflow-y-auto pr-0.5">
            <div
              v-for="u in node.updates.slice(0, 5)"
              :key="u.cve_id"
              class="p-2 rounded-lg bg-slate-950 border border-slate-800 text-[10px]"
            >
              <div class="flex items-center justify-between gap-2">
                <span class="text-white font-bold">{{ u.component }}</span>
                <span :class="u.severity === 'CRITICAL' ? 'text-rose-400 font-bold' : 'text-amber-300 font-bold'">
                  {{ u.severity }} {{ u.cvss }}
                </span>
              </div>
              <div class="text-slate-400 truncate mt-0.5">{{ u.title }}</div>
            </div>
          </div>
        </div>

        <!-- 5. Derniers événements liés au nœud -->
        <div class="space-y-2">
          <div class="flex items-center justify-between text-[11px] font-bold text-slate-200">
            <span>{{ isEn ? 'Recent Live Events' : 'Événements Récents' }}</span>
            <span class="text-[10px] text-slate-500 tabular-nums">{{ events.length }}</span>
          </div>
          <div v-if="events.length === 0" class="p-2.5 rounded-lg bg-slate-950/60 border border-slate-800 text-[11px] text-slate-500 italic">
            {{ isEn ? 'No recent security event recorded on this node.' : 'Aucun événement récent enregistré sur ce nœud.' }}
          </div>
          <div v-else class="space-y-1.5 max-h-[175px] overflow-y-auto pr-0.5">
            <div
              v-for="(ev, idx) in events.slice(0, 6)"
              :key="ev.id || idx"
              class="p-2 rounded-lg bg-slate-950 border border-slate-800/80 text-[10px] space-y-0.5"
            >
              <div class="flex items-center justify-between gap-2">
                <span
                  :class="[
                    'px-1.5 py-0.5 rounded font-bold text-[9px]',
                    ev.decision === 'BLOCK' || ev.action === 'BLOCK'
                      ? 'bg-rose-500/20 text-rose-300 border border-rose-500/30'
                      : 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/30'
                  ]"
                >
                  {{ ev.threat_type || ev.decision || 'EVENT' }}
                </span>
                <span class="text-slate-500">{{ ev.client_ip || '' }}</span>
              </div>
              <div class="text-slate-300 truncate">{{ ev.target || ev.fqdn || ev.request_uri || 'Flux réseau' }}</div>
            </div>
          </div>
        </div>
      </div>

      <!-- Pied de Sidepanel : Actions de Drill-Down -->
      <div class="p-3.5 border-t border-slate-800 bg-slate-950/80 grid grid-cols-2 gap-2">
        <button
          v-if="node.kind === 'server'"
          type="button"
          @click="$emit('switch-nav', 'telemetry')"
          class="px-3 py-2 rounded-lg bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/40 text-cyan-300 font-bold text-[11px] cursor-pointer transition-colors"
        >
          Télémétrie &amp; Procs →
        </button>
        <button
          v-if="node.kind === 'server'"
          type="button"
          @click="$emit('switch-nav', 'audit')"
          class="px-3 py-2 rounded-lg bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-500/40 text-emerald-300 font-bold text-[11px] cursor-pointer transition-colors"
        >
          Diagnostic &amp; MàJ →
        </button>

        <button
          v-if="node.kind !== 'server'"
          type="button"
          @click="$emit('switch-nav', 'streams')"
          class="px-3 py-2 rounded-lg bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/40 text-cyan-300 font-bold text-[11px] cursor-pointer transition-colors"
        >
          Flux &amp; Logs Live →
        </button>
        <button
          v-if="node.kind !== 'server'"
          type="button"
          @click="$emit('switch-nav', 'triage')"
          class="px-3 py-2 rounded-lg bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-500/40 text-emerald-300 font-bold text-[11px] cursor-pointer transition-colors"
        >
          Triage Kanban →
        </button>
      </div>
    </aside>
  </transition>
</template>

<script setup lang="ts">
import { computed } from 'vue';
import type { ProcessEnergy } from '../../services/api/telemetryApi';
import type { ServerUpdateItem } from '../../services/api/auditApi';

export interface TopologyInspectorNode {
  id: string;
  kind: 'internet' | 'gate-proxy' | 'server' | 'egress-gateway';
  title: string;
  subtitle: string;
  status: 'healthy' | 'warning' | 'critical';
  kpis: Array<{ label: string; value: string; sub?: string; colorClass?: string }>;
  meta?: Array<{ label: string; value: string }>;
  updates?: ServerUpdateItem[];
}

export interface TopologyEventItem {
  id?: string;
  direction?: string;
  decision?: string;
  action?: string;
  threat_type?: string;
  client_ip?: string;
  target?: string;
  fqdn?: string;
  request_uri?: string;
}

const props = defineProps<{
  node: TopologyInspectorNode | null;
  topProcesses: ProcessEnergy[];
  events: TopologyEventItem[];
  isEn: boolean;
}>();

defineEmits<{
  (e: 'close'): void;
  (e: 'switch-nav', nav: string): void;
}>();

const nodeTypeLabel = computed(() => {
  if (!props.node) return '';
  switch (props.node.kind) {
    case 'internet':
      return props.isEn ? 'External Perimeter' : 'Périmètre Externe';
    case 'gate-proxy':
      return props.isEn ? 'Ingress PEP / WAF' : 'Bouclier Ingress WAF';
    case 'egress-gateway':
      return props.isEn ? 'Egress DNS Sinkhole' : 'Passerelle Egress :5053';
    default:
      return props.isEn ? 'Enrolled Server Node' : 'Serveur Connecté';
  }
});

const accentTextClass = computed(() => {
  if (!props.node) return 'text-cyan-400';
  if (props.node.status === 'critical') return 'text-rose-400';
  if (props.node.status === 'warning') return 'text-amber-400';
  if (props.node.kind === 'gate-proxy') return 'text-emerald-400';
  if (props.node.kind === 'egress-gateway') return 'text-amber-400';
  return 'text-cyan-400';
});

const accentDotClass = computed(() => {
  if (!props.node) return 'bg-cyan-400';
  if (props.node.status === 'critical') return 'bg-rose-400';
  if (props.node.status === 'warning') return 'bg-amber-400';
  if (props.node.kind === 'gate-proxy') return 'bg-emerald-400';
  if (props.node.kind === 'egress-gateway') return 'bg-amber-400';
  return 'bg-cyan-400';
});
</script>
