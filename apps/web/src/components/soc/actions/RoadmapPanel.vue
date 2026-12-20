<template>
  <div class="space-y-5 text-xs">
    <div class="p-5 rounded-lg bg-slate-900/75 border border-slate-800/90">
      <div class="flex items-center gap-2 text-[11px] font-mono text-emerald-400 font-semibold uppercase tracking-wider mb-1">
        <AegisIcon name="layers" size="xs" />
        <span>{{ isEn ? 'AGPLv3 TECHNICAL ARCHITECTURE & ROADMAP STATUS' : 'ÉTAT TECHNIQUE DE L’ARCHITECTURE & FEUILLE DE ROUTE AGPLv3' }}</span>
      </div>
      <h2 class="text-base sm:text-lg font-bold text-white tracking-tight">
        {{ isEn
          ? 'Production Modules (v1.3.1 — P0/P1 & Anti-Artex Delivered) vs Upcoming Milestones (v1.4 & P2/P3)'
          : 'Modules en Production (v1.3.1 — Verrous P0/P1 & Anti-Artex Livrés) vs Prochains Jalons (v1.4 & P2/P3)' }}
      </h2>
      <p class="text-slate-400 text-xs mt-1">
        {{ isEn
          ? 'Complete auditability of delivered defense-in-depth capabilities and upcoming multi-server & enterprise milestones.'
          : 'Traçabilité technique des verrous de défense en profondeur actifs dans ce dépôt et des prochains jalons multi-serveurs et entreprise.' }}
      </p>

      <div class="mt-5 grid grid-cols-1 lg:grid-cols-2 gap-4">
        <!-- Colonne 1 : En Production v1.3.1 -->
        <div class="p-4 rounded-lg bg-slate-950/90 border border-slate-800 space-y-3">
          <div class="flex items-center justify-between pb-2.5 border-b border-slate-800">
            <span class="text-emerald-400 font-semibold uppercase tracking-wider flex items-center gap-1.5">
              <AegisIcon name="check" size="xs" />
              <span>{{ isEn ? 'ACTIVE IN PRODUCTION (v1.3.1 — P0, P1 & P1.5)' : 'ACTIF EN PRODUCTION (v1.3.1 — P0, P1 & P1.5)' }}</span>
            </span>
            <span class="px-2 py-0.5 rounded bg-emerald-500/15 border border-emerald-500/30 font-mono text-[10px] text-emerald-300">
              v1.3.1
            </span>
          </div>

          <ul class="space-y-2.5 text-slate-300 leading-relaxed">
            <li>
              <strong class="text-white">{{ isEn ? 'Locks #1–#4 (P0/P1) — Edge, Egress & Host Hardening:' : 'Verrous n°1–4 (P0/P1) — Durcissement Edge, Egress & Hôte :' }}</strong>
              {{ isEn
                ? 'DNS-to-IP allowlist (:5053), 3-pass multi-encoding canonicalization, rate-limiting (429) & Auto-Jail, HTTP 431 caps, and Rust procfs shell-spawn watch.'
                : 'Allowlist DNS-to-IP (:5053), canonisation multi-encodage 3 passes, Rate-Limiting (429) & Auto-Jail, plafonds HTTP 431 et sonde Rust anti-spawn.' }}
            </li>
            <li>
              <strong class="text-white">{{ isEn ? 'Lock #5 (P1) — Continuous Posture, PQC & CERT-FR (Alerts + Advisories):' : 'Verrou n°5 (P1) — Posture Continue, PQC & CERT-FR (Alertes + Avis) :' }}</strong>
              {{ isEn
                ? 'Scheduled passive audits (6h/12h/24h), drift detection, ML-KEM probe, guided Traefik/Nginx/Caddy/PHP snippets, and full ANSSI CERT-FR JSON ingestion.'
                : 'Audits planifiés (6h/12h/24h), détection de dérive, sonde ML-KEM, snippets Traefik/Nginx/Caddy/PHP et ingestion complète CERT-FR (Alertes + Avis JSON).' }}
            </li>
            <li>
              <strong class="text-white">{{ isEn ? 'Lock #5-Bis (P1.5) — Sovereign "Anti-Artex" Shield:' : 'Verrou n°5-Bis (P1.5) — Bouclier Souverain « Anti-Artex » :' }}</strong>
              {{ isEn
                ? 'Opaque 403 Stealth Block, Adaptive Tarpit, Canary Honeypot, OAST/LOTC DNS Sinkhole, Anti-BOLA/IDOR, and BFF cryptographic session context-binding.'
                : 'Mode 403 opaque, Tarpit adaptatif, Canary Honeypot, Sinkhole DNS OAST/LOTC, bouclier API BOLA/IDOR et scellement cryptographique de session BFF.' }}
            </li>
            <li>
              <strong class="text-white">{{ isEn ? 'v1.3.1 (P1.6) — Control Plane Lockdown & Anti-Spoofing:' : 'v1.3.1 (P1.6) — Verrouillage Control Plane & Anti-Spoofing :' }}</strong>
              {{ isEn
                ? 'Internal token auth on mutating routes, trusted-proxy X-Forwarded-For resolution, strict OIDC PKCE validation, and ephemeral 256-bit session secrets.'
                : 'Authentification interne sur les routes mutatrices, résolution IP anti-spoofing, validation PKCE OIDC stricte et clés de session éphémères 256 bits.' }}
            </li>
          </ul>
        </div>

        <!-- Colonne 2 : En cours v1.4 & Prochains Jalons P2 / P3 -->
        <div class="p-4 rounded-lg bg-slate-950/90 border border-slate-800 space-y-3">
          <div class="flex items-center justify-between pb-2.5 border-b border-slate-800">
            <span class="text-slate-200 font-semibold uppercase tracking-wider flex items-center gap-1.5">
              <AegisIcon name="layers" size="xs" class="text-emerald-400" />
              <span>{{ isEn ? 'IN PROGRESS (v1.4) & ENTERPRISE ROADMAP (P2/P3)' : 'EN COURS (v1.4) & PROCHAINS JALONS (P2/P3)' }}</span>
            </span>
            <span class="px-2 py-0.5 rounded bg-amber-500/15 border border-amber-500/30 font-mono text-[10px] text-amber-300">
              v1.4 · P2 · P3
            </span>
          </div>

          <ul class="space-y-2.5 text-slate-300 leading-relaxed">
            <li>
              <strong class="text-white">{{ isEn ? 'v1.4 (In Progress) — Multi-Server Cockpit & Process Power Attribution:' : 'v1.4 (En cours) — Cockpit Multi-Serveurs & Conso par Processus :' }}</strong>
              {{ isEn
                ? 'Global fleet ↔ per-server view with real Rust /proc & cgroup RAPL Watts/gCO₂ attribution for every running process and container.'
                : 'Vision globale ↔ par serveur avec attribution RAPL réelle (Watts/gCO₂/RAM/CPU) par processus et conteneur via telemetry-agent Rust.' }}
            </li>
            <li>
              <strong class="text-white">{{ isEn ? 'v1.4 (In Progress) — Continuous Per-Server Diagnostics & Updates:' : 'v1.4 (En cours) — Diagnostic Continu & Mises à Jour par Serveur :' }}</strong>
              {{ isEn
                ? 'Always-up-to-date server posture correlating exposed domains, lightweight software inventory, and live CERT-FR advisories.'
                : 'Posture toujours à jour par serveur corrélant domaines exposés, inventaire logiciel léger et avis CERT-FR en direct.' }}
            </li>
            <li>
              <strong class="text-white">{{ isEn ? 'v1.4 (In Progress) — Frugal Live Isometric Network Topology:' : 'v1.4 (En cours) — Topologie Réseau Isométrique Temps Réel :' }}</strong>
              {{ isEn
                ? 'Zero-WebGL interactive SVG isometric map (Internet → Gate Proxy → Servers → Egress Sinkhole) animated by live SSE events with server drill-down.'
                : 'Carte SVG isométrique interactive sobre (Internet → Gate Proxy → Serveurs → Egress Sinkhole) animée en direct par SSE avec drill-down serveur.' }}
            </li>
            <li>
              <strong class="text-white">{{ isEn ? 'P2 — Coraza WAF (OWASP CRS v4), Go Edge, eBPF/XDP & PQC mTLS:' : 'P2 — Coraza WAF (OWASP CRS v4), Edge Go, eBPF/XDP & mTLS PQC :' }}</strong>
              {{ isEn
                ? 'Native Go consolidation, real-time kernel SIGKILL/XDP_DROP, and hybrid X25519MLKEM768 mTLS telemetry.'
                : 'Consolidation native Go, confinement noyau temps réel SIGKILL/XDP_DROP et télémétrie mTLS hybride X25519MLKEM768.' }}
            </li>
            <li>
              <strong class="text-white">{{ isEn ? 'P3 — "Two-Door" AI Governance, Zero-Trust MCP & AI Act Ledger:' : 'P3 — Gouvernance IA « Two-Door », MCP Zero-Trust & Registre AI Act :' }}</strong>
              {{ isEn
                ? 'Zero-Secret Placeholder DLP, per-identity MCP tool filtering, and Ed25519 + ML-DSA-65 signed audit trail.'
                : 'DLP Zero-Secret Placeholder, filtrage d’outils MCP par identité et registre immuable signé Ed25519 + ML-DSA-65.' }}
            </li>
          </ul>
        </div>
      </div>
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed } from 'vue';
import AegisIcon from '../AegisIcon.vue';
import { useI18n } from '../../../composables/useI18n';

const { locale } = useI18n();
const isEn = computed(() => locale.value === 'en');
</script>
