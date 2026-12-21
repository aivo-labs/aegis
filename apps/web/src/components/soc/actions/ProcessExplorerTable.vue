<template>
  <div class="space-y-3 mt-3">
    <!-- Barre de recherche & tri -->
    <div class="flex flex-wrap items-center justify-between gap-2">
      <input
        v-model="searchQuery"
        type="text"
        placeholder="Filtrer par PID, nom, commande, namespace ou serveur..."
        class="flex-1 min-w-[220px] px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-800 text-slate-200 text-xs focus:outline-none focus:border-cyan-500"
      />
      <div class="flex items-center gap-1 text-[10px]">
        <span class="text-slate-500 mr-1">Tri :</span>
        <button
          v-for="opt in sortOptions"
          :key="opt.key"
          type="button"
          @click="sortBy = opt.key"
          :class="[
            'px-2 py-1 rounded border cursor-pointer font-bold transition-colors',
            sortBy === opt.key
              ? 'bg-cyan-500/20 border-cyan-500/40 text-cyan-300'
              : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-white'
          ]"
        >
          {{ opt.label }}
        </button>
      </div>
    </div>

    <div v-if="filteredProcesses.length === 0" class="py-8 text-center text-slate-400 text-xs bg-slate-950/60 rounded-xl border border-slate-800/70 px-4">
      <p class="font-semibold text-slate-300">Aucun snapshot de processus reçu pour ce serveur.</p>
      <p class="text-[11px] text-slate-500 mt-1">
        Assurez-vous que <code class="text-cyan-300">telemetry-agent</code> (v1.4+) tourne avec <code class="text-slate-300">/proc</code> monté sur le serveur sélectionné.
      </p>
    </div>

    <div v-else class="overflow-x-auto rounded-xl border border-slate-800/80 bg-slate-950/80 max-h-[460px] overflow-y-auto">
      <table class="w-full text-left border-collapse text-[11px] tabular-nums">
        <thead class="sticky top-0 bg-slate-900/95 text-slate-400 text-[10px] uppercase tracking-wider border-b border-slate-800">
          <tr>
            <th class="py-2 px-3">PID</th>
            <th class="py-2 px-3">Processus / Commande</th>
            <th v-if="showServerColumn" class="py-2 px-3">Serveur</th>
            <th class="py-2 px-3">Namespace</th>
            <th class="py-2 px-3 text-right">CPU</th>
            <th class="py-2 px-3 text-right">RAM</th>
            <th class="py-2 px-3 text-right">Puissance</th>
            <th class="py-2 px-3 text-right">CO₂</th>
          </tr>
        </thead>
        <tbody class="divide-y divide-slate-800/60">
          <tr
            v-for="proc in filteredProcesses"
            :key="`${proc.node_id}-${proc.pid}-${proc.name}`"
            class="hover:bg-slate-900/70 transition-colors"
          >
            <td class="py-2 px-3 text-slate-500">{{ proc.pid || '—' }}</td>
            <td class="py-2 px-3 max-w-[240px]">
              <div class="text-white font-bold truncate" :title="proc.cmdline">{{ proc.name }}</div>
              <div class="text-[10px] text-slate-500 truncate" :title="proc.cmdline">{{ proc.cmdline }}</div>
            </td>
            <td v-if="showServerColumn" class="py-2 px-3">
              <button
                type="button"
                @click="$emit('select-node', proc.node_id)"
                class="text-cyan-300 hover:underline cursor-pointer truncate max-w-[120px] block"
                title="Filtrer sur ce serveur"
              >
                {{ proc.hostname }}
              </button>
            </td>
            <td class="py-2 px-3">
              <span class="px-1.5 py-0.5 rounded bg-slate-900 border border-slate-800 text-amber-300 text-[10px]">
                {{ proc.namespace }}
              </span>
            </td>
            <td class="py-2 px-3 text-right text-cyan-300">{{ proc.cpu_pct.toFixed(1) }}%</td>
            <td class="py-2 px-3 text-right text-slate-200">{{ proc.memory_mb.toFixed(0) }} Mo</td>
            <td class="py-2 px-3 text-right">
              <span class="text-amber-400 font-bold">{{ proc.watts.toFixed(2) }} W</span>
              <span class="text-[10px] text-slate-500 ml-1">({{ proc.share_pct.toFixed(1) }}%)</span>
            </td>
            <td class="py-2 px-3 text-right text-emerald-400">{{ proc.carbon_gco2.toFixed(2) }} g</td>
          </tr>
        </tbody>
      </table>
    </div>
  </div>
</template>

<script setup lang="ts">
import { ref, computed } from 'vue';
import type { ProcessEnergy } from '../../../services/api/telemetryApi';

const props = defineProps<{
  processes: ProcessEnergy[];
  showServerColumn: boolean;
}>();

defineEmits<{
  (e: 'select-node', nodeId: string): void;
}>();

const searchQuery = ref('');
const sortBy = ref<'watts' | 'cpu_pct' | 'memory_mb' | 'carbon_gco2'>('watts');
const sortOptions: Array<{ key: 'watts' | 'cpu_pct' | 'memory_mb' | 'carbon_gco2'; label: string }> = [
  { key: 'watts', label: 'Watts' },
  { key: 'cpu_pct', label: 'CPU %' },
  { key: 'memory_mb', label: 'RAM' },
  { key: 'carbon_gco2', label: 'CO₂' },
];

const filteredProcesses = computed(() => {
  const q = searchQuery.value.trim().toLowerCase();
  const list = q
    ? props.processes.filter(p =>
        p.name.toLowerCase().includes(q) ||
        p.cmdline.toLowerCase().includes(q) ||
        p.namespace.toLowerCase().includes(q) ||
        p.hostname.toLowerCase().includes(q) ||
        String(p.pid).includes(q)
      )
    : [...props.processes];

  const key = sortBy.value;
  return list.sort((a, b) => (b[key] || 0) - (a[key] || 0));
});
</script>
