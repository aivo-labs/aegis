<template>
  <div class="p-5 rounded-lg bg-slate-900/75 border border-slate-800/90 space-y-4">
    <!-- En-tête Santé & Mises à Jour par Serveur -->
    <div class="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-3 border-b border-slate-800">
      <div>
        <div class="flex items-center gap-2 text-[11px] font-mono text-cyan-400 font-semibold uppercase tracking-wider mb-1">
          <AegisIcon name="server" size="xs" />
          <span>{{ isEn ? 'CONTINUOUS PER-SERVER DIAGNOSTICS & LIVE UPDATES' : 'DIAGNOSTIC CONTINU & MISES À JOUR EN DIRECT PAR SERVEUR' }}</span>
        </div>
        <h2 class="text-base sm:text-lg font-bold text-white tracking-tight">
          {{ isEn
            ? 'Live Fleet Posture, Detected Stack & Pending Security Updates'
            : 'Santé du Parc, Composants Détectés & Éléments à Mettre à Jour en Direct' }}
        </h2>
        <p class="text-xs text-slate-400 mt-0.5">
          {{ isEn
            ? 'Automatically cross-references each server inventory & monitored domains against live ANSSI CERT-FR advisories.'
            : 'Croise automatiquement l’inventaire de chaque serveur connecté et ses domaines avec les avis CERT-FR (ANSSI) en direct.' }}
        </p>
      </div>

      <button
        type="button"
        @click="fetchServersPosture"
        :disabled="isLoading"
        class="px-3 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-slate-200 text-xs font-semibold cursor-pointer transition-colors flex items-center gap-1.5 shrink-0"
      >
        <AegisIcon name="refresh" size="xs" :class="isLoading ? 'animate-spin' : ''" />
        <span>{{ isLoading ? (isEn ? 'Refreshing...' : 'Actualisation...') : (isEn ? 'Refresh Fleet' : 'Actualiser le Parc') }}</span>
      </button>
    </div>

    <!-- État vide / chargement -->
    <div v-if="isLoading && servers.length === 0" class="py-6 text-center text-xs font-mono text-slate-400 animate-pulse">
      {{ isEn ? 'Loading live server posture...' : 'Chargement de la posture en direct des serveurs...' }}
    </div>

    <div v-else-if="servers.length === 0" class="py-6 text-center text-xs text-slate-400 bg-slate-950/60 rounded-lg border border-slate-800/70">
      {{ isEn
        ? 'No connected server detected yet. Enroll a server with telemetry-agent to activate continuous per-server diagnostics.'
        : 'Aucun serveur connecté détecté pour le moment. Enrôlez un serveur avec telemetry-agent pour activer le diagnostic continu par serveur.' }}
    </div>

    <!-- Grille des Serveurs Connectés -->
    <div v-else class="space-y-4">
      <div class="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3 font-mono text-xs">
        <button
          v-for="srv in servers"
          :key="srv.node_id"
          type="button"
          @click="selectedNodeId = srv.node_id"
          :class="[
            'text-left p-3.5 rounded-xl border transition-all cursor-pointer space-y-2',
            selectedNodeId === srv.node_id
              ? 'bg-cyan-950/30 border-cyan-500/70 shadow-sm'
              : 'bg-slate-950/80 border-slate-800 hover:border-slate-600'
          ]"
        >
          <div class="flex items-center justify-between gap-2">
            <span class="font-bold text-white truncate">{{ srv.hostname }}</span>
            <span :class="['px-2 py-0.5 rounded text-[10px] font-bold border shrink-0', statusBadgeClass(srv.posture_status)]">
              {{ statusLabel(srv.posture_status) }}
            </span>
          </div>

          <div class="text-[11px] text-slate-400 truncate">
            {{ srv.ip }} · {{ srv.provider }}
          </div>

          <div class="text-[10px] text-slate-500 truncate" :title="srv.os_info">
            {{ srv.os_info || 'Linux Server' }}
          </div>

          <div class="pt-2 border-t border-slate-800/80 flex items-center justify-between text-[11px] tabular-nums">
            <span>
              {{ isEn ? 'Health:' : 'Santé :' }}
              <strong :class="srv.health_score >= 85 ? 'text-emerald-400' : (srv.health_score >= 65 ? 'text-amber-400' : 'text-rose-400')">
                {{ srv.health_score }}/100
              </strong>
            </span>
            <span class="text-slate-300">
              <strong :class="srv.updates_required.length > 0 ? 'text-amber-300' : 'text-emerald-400'">
                {{ srv.updates_required.length }}
              </strong>
              {{ isEn ? 'update(s)' : 'MàJ' }}
              · {{ srv.monitored_domains.length }} {{ isEn ? 'dom.' : 'dom.' }}
            </span>
          </div>
        </button>
      </div>

      <!-- Panneau de Détail du Serveur Sélectionné -->
      <div v-if="activeServer" class="p-4 rounded-xl bg-slate-950/90 border border-slate-800 space-y-4">
        <div class="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-slate-800/80">
          <div class="flex flex-wrap items-center gap-2 font-mono text-xs">
            <span class="text-cyan-400 font-bold uppercase text-[10px]">{{ isEn ? 'Selected Server:' : 'Serveur sélectionné :' }}</span>
            <strong class="text-white text-sm">{{ activeServer.hostname }}</strong>
            <span class="text-slate-500">({{ activeServer.ip }})</span>
            <span v-if="activeServer.kernel_version" class="px-2 py-0.5 rounded bg-slate-900 border border-slate-800 text-slate-300 text-[10px]">
              Kernel {{ activeServer.kernel_version }}
            </span>
          </div>
          <div class="flex flex-wrap items-center gap-1.5">
            <span
              v-for="comp in activeServer.components"
              :key="comp.name"
              class="px-2 py-0.5 rounded bg-slate-900 border border-slate-800 text-slate-300 font-mono text-[10px]"
            >
              {{ comp.name }} <span v-if="comp.version && comp.version !== 'actif'" class="text-cyan-300">{{ comp.version }}</span>
            </span>
            <span v-if="activeServer.components.length === 0" class="text-[11px] text-slate-500 italic">
              {{ isEn ? 'Waiting for agent inventory...' : 'En attente de l’inventaire agent...' }}
            </span>
          </div>
        </div>

        <div class="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <!-- Colonne 1 : Éléments à mettre à jour (Corrélation CERT-FR) -->
          <div class="space-y-2.5">
            <div class="flex items-center justify-between text-xs">
              <h3 class="font-bold text-white uppercase tracking-wider text-[11px] font-mono">
                {{ isEn ? 'Components & Updates to Apply (CERT-FR Live)' : 'Éléments à Mettre à Jour (Corrélation CERT-FR)' }}
              </h3>
              <span class="font-mono text-[11px] text-slate-400 tabular-nums">
                {{ activeServer.updates_required.length }} {{ isEn ? 'finding(s)' : 'élément(s)' }}
              </span>
            </div>

            <div v-if="activeServer.updates_required.length === 0" class="p-4 rounded-lg bg-emerald-950/20 border border-emerald-500/30 text-emerald-300 text-xs">
              {{ isEn
                ? 'No pending CERT-FR security update matched against this server’s active components.'
                : 'Aucune mise à jour critique CERT-FR en attente sur les composants actifs détectés de ce serveur.' }}
            </div>

            <div v-else class="space-y-2 max-h-[340px] overflow-y-auto pr-1">
              <div
                v-for="upd in activeServer.updates_required"
                :key="upd.cve_id"
                class="p-3 rounded-lg bg-slate-900/90 border border-slate-800 space-y-1.5 text-xs"
              >
                <div class="flex flex-wrap items-center justify-between gap-2 font-mono text-[10px]">
                  <div class="flex items-center gap-1.5">
                    <span
                      :class="[
                        'px-1.5 py-0.5 rounded font-bold border',
                        upd.severity === 'CRITICAL'
                          ? 'bg-rose-500/20 text-rose-300 border-rose-500/40'
                          : 'bg-amber-500/15 text-amber-300 border-amber-500/30'
                      ]"
                    >
                      {{ upd.severity }} · CVSS {{ upd.cvss }}
                    </span>
                    <span class="text-white font-bold">{{ upd.component }}</span>
                    <span class="text-slate-400">{{ upd.cve_id }}</span>
                  </div>
                  <span
                    :class="[
                      'px-1.5 py-0.5 rounded border text-[10px]',
                      upd.blocked_by_aegis
                        ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30'
                        : 'bg-rose-500/10 text-rose-300 border-rose-500/30'
                    ]"
                  >
                    {{ upd.blocked_by_aegis
                      ? (isEn ? 'Virtual Patch Active' : 'Virtual Patch Actif')
                      : (isEn ? 'Host Update Required' : 'MàJ Hôte Requise') }}
                  </span>
                </div>
                <div class="text-slate-200 font-semibold text-xs">{{ upd.title }}</div>
                <div class="text-[11px] text-slate-400">
                  <strong class="text-slate-300">{{ isEn ? 'Affected:' : 'Versions :' }}</strong> {{ upd.affected_versions }}
                </div>
                <div class="flex items-center justify-between gap-2 pt-1 text-[10px] font-mono">
                  <span class="text-slate-500">{{ upd.published_at }}</span>
                  <a
                    v-if="upd.advisory_url"
                    :href="upd.advisory_url"
                    target="_blank"
                    rel="noopener noreferrer"
                    class="text-cyan-400 hover:text-cyan-300 hover:underline"
                  >
                    {{ isEn ? 'View CERT-FR Advisory →' : 'Consulter l’avis CERT-FR →' }}
                  </a>
                </div>
              </div>
            </div>
          </div>

          <!-- Colonne 2 : Domaines Surveillés en Continu sur ce Serveur -->
          <div class="space-y-2.5">
            <div class="flex items-center justify-between text-xs">
              <h3 class="font-bold text-white uppercase tracking-wider text-[11px] font-mono">
                {{ isEn ? 'Continuously Monitored Domains' : 'Domaines Surveillés en Continu' }}
              </h3>
              <span class="font-mono text-[10px] text-emerald-400">
                {{ isEn ? 'Auto-refresh active' : 'Rafraîchissement auto actif' }}
              </span>
            </div>

            <!-- Ajout rapide d'un domaine à ce serveur -->
            <form @submit.prevent="handleAddDomain" class="flex items-center gap-2">
              <input
                v-model="newDomainInput"
                type="text"
                :placeholder="isEn ? 'Add domain (e.g. aivo.fr)...' : 'Lier un domaine (ex: aivo.fr)...'"
                class="flex-1 px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-800 text-white font-mono text-xs focus:outline-none focus:border-cyan-500"
              />
              <button
                type="submit"
                :disabled="isSavingDomains || !newDomainInput.trim()"
                class="px-3 py-1.5 rounded-lg bg-cyan-500/20 hover:bg-cyan-500/30 border border-cyan-500/40 text-cyan-300 font-semibold text-xs cursor-pointer transition-colors disabled:opacity-50"
              >
                {{ isSavingDomains ? '...' : (isEn ? 'Link & Scan' : 'Lier & Auditer') }}
              </button>
            </form>

            <div v-if="activeServer.domains_posture.length === 0" class="p-4 rounded-lg bg-slate-900/60 border border-slate-800 text-slate-400 text-xs">
              {{ isEn
                ? 'No domain linked to this server yet. Link your exposed domains above so Aegis keeps their security & EcoIndex diagnostics permanently up to date.'
                : 'Aucun domaine encore lié à ce serveur. Associez vos domaines exposés ci-dessus pour qu’Aegis maintienne automatiquement leurs diagnostics à jour.' }}
            </div>

            <div v-else class="space-y-2">
              <div
                v-for="dom in activeServer.domains_posture"
                :key="dom.domain"
                class="p-3 rounded-lg bg-slate-900/90 border border-slate-800 flex flex-wrap items-center justify-between gap-2 font-mono text-xs"
              >
                <div class="min-w-0">
                  <div class="text-white font-bold truncate">{{ dom.domain }}</div>
                  <div class="text-[10px] text-slate-400 flex flex-wrap items-center gap-2 mt-0.5 tabular-nums">
                    <span>
                      Sécurité :
                      <strong :class="dom.security_score >= 75 ? 'text-emerald-400' : (dom.security_score >= 50 ? 'text-amber-400' : 'text-rose-400')">
                        {{ dom.security_score }}/100 ({{ dom.security_grade }})
                      </strong>
                    </span>
                    <span>• Eco : <strong class="text-cyan-300">{{ dom.eco_grade }}</strong></span>
                    <span :class="dom.pqc_ready ? 'text-emerald-400' : 'text-amber-300'">
                      • {{ dom.pqc_ready ? 'PQC OK' : 'PQC Absent' }}
                    </span>
                  </div>
                </div>

                <div class="flex items-center gap-1.5 shrink-0">
                  <button
                    type="button"
                    @click="$emit('inspect-domain', dom.domain)"
                    class="px-2 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-200 text-[10px] font-semibold cursor-pointer"
                  >
                    {{ isEn ? 'Inspect' : 'Voir' }}
                  </button>
                  <button
                    type="button"
                    @click="handleRemoveDomain(dom.domain)"
                    class="px-2 py-1 rounded bg-slate-950 hover:bg-rose-950/60 border border-slate-800 hover:border-rose-500/40 text-slate-400 hover:text-rose-300 text-[10px] cursor-pointer"
                    :title="isEn ? 'Unlink domain' : 'Retirer ce domaine'"
                  >
                    ×
                  </button>
                </div>
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  </div>
</template>

<script setup lang="ts">
import { ref, computed, onMounted } from 'vue';
import AegisIcon from '../AegisIcon.vue';
import { useI18n } from '../../../composables/useI18n';
import { auditApi, type ServerPostureReport } from '../../../services/api/auditApi';

defineEmits<{
  (e: 'inspect-domain', domain: string): void;
}>();

const { locale } = useI18n();
const isEn = computed(() => locale.value === 'en');

const servers = ref<ServerPostureReport[]>([]);
const selectedNodeId = ref<string>('');
const isLoading = ref(false);
const isSavingDomains = ref(false);
const newDomainInput = ref('');

const activeServer = computed(() =>
  servers.value.find(s => s.node_id === selectedNodeId.value) || servers.value[0] || null
);

function statusBadgeClass(status: string): string {
  if (status === 'ACTION_REQUIRED') {
    return 'bg-rose-500/20 text-rose-300 border-rose-500/40';
  }
  if (status === 'UPDATES_RECOMMENDED') {
    return 'bg-amber-500/15 text-amber-300 border-amber-500/40';
  }
  return 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40';
}

function statusLabel(status: string): string {
  if (status === 'ACTION_REQUIRED') {
    return isEn.value ? 'Action Required' : 'Action requise';
  }
  if (status === 'UPDATES_RECOMMENDED') {
    return isEn.value ? 'Updates Available' : 'MàJ recommandées';
  }
  return isEn.value ? 'Up to Date' : 'À jour';
}

async function fetchServersPosture() {
  isLoading.value = true;
  try {
    const res = await auditApi.getServersPosture();
    if (res.ok && res.data && Array.isArray(res.data.servers)) {
      servers.value = res.data.servers;
      if (!selectedNodeId.value && servers.value.length > 0) {
        selectedNodeId.value = servers.value[0].node_id;
      }
    }
  } finally {
    isLoading.value = false;
  }
}

async function handleAddDomain() {
  const srv = activeServer.value;
  const dom = newDomainInput.value.trim();
  if (!srv || !dom) return;

  isSavingDomains.value = true;
  try {
    const nextDomains = Array.from(new Set([...(srv.monitored_domains || []), dom]));
    const res = await auditApi.updateServerDomains(srv.node_id, nextDomains, true);
    if (res.ok) {
      newDomainInput.value = '';
      await fetchServersPosture();
    }
  } finally {
    isSavingDomains.value = false;
  }
}

async function handleRemoveDomain(domainToRemove: string) {
  const srv = activeServer.value;
  if (!srv) return;
  isSavingDomains.value = true;
  try {
    const nextDomains = (srv.monitored_domains || []).filter(d => d !== domainToRemove);
    const res = await auditApi.updateServerDomains(srv.node_id, nextDomains, false);
    if (res.ok) {
      await fetchServersPosture();
    }
  } finally {
    isSavingDomains.value = false;
  }
}

onMounted(() => {
  fetchServersPosture();
});
</script>
