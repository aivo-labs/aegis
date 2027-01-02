<template>
  <div class="space-y-5 text-xs">
    <div class="p-5 rounded-lg bg-slate-900/75 border border-slate-800/90">
      <div class="flex items-center gap-2 text-[11px] font-mono text-emerald-400 font-semibold uppercase tracking-wider mb-1">
        <AegisIcon name="layers" size="xs" />
        <span>{{ isEn ? 'AGPLv3 TECHNICAL ARCHITECTURE & ROADMAP STATUS' : 'ÉTAT TECHNIQUE DE L’ARCHITECTURE & FEUILLE DE ROUTE AGPLv3' }}</span>
      </div>
      <h2 class="text-base sm:text-lg font-bold text-white tracking-tight">
        {{ isEn
          ? 'Production Modules (v1.5.3 — Go/Coraza CRS v4, eBPF/XDP, Topology & Anti-Artex) vs Upcoming Milestones (P2/P3)'
          : 'Modules en Production (v1.5.3 — Go/Coraza CRS v4, eBPF/XDP, Topologie & Anti-Artex) vs Prochains Jalons (P2/P3)' }}
      </h2>
      <p class="text-slate-400 text-xs mt-1">
        {{ isEn
          ? 'Complete auditability of delivered defense-in-depth capabilities in v1.5.3 and upcoming post-quantum & AI governance milestones.'
          : 'Traçabilité technique des verrous de défense en profondeur actifs dans la v1.5.3 et des prochains jalons post-quantiques et gouvernance IA.' }}
      </p>

      <div class="mt-5 grid grid-cols-1 lg:grid-cols-2 gap-4">
        <!-- Colonne 1 : En Production v1.5.3 -->
        <div class="p-4 rounded-lg bg-slate-950/90 border border-slate-800 space-y-3">
          <div class="flex items-center justify-between pb-2.5 border-b border-slate-800">
            <span class="text-emerald-400 font-semibold uppercase tracking-wider flex items-center gap-1.5">
              <AegisIcon name="check" size="xs" />
              <span>{{ isEn ? 'ACTIVE IN PRODUCTION (v1.5.3 — P0, P1 & P2 CORE)' : 'ACTIF EN PRODUCTION (v1.5.3 — SOCLE P0, P1 & P2)' }}</span>
            </span>
            <span class="px-2 py-0.5 rounded bg-emerald-500/15 border border-emerald-500/30 font-mono text-[10px] text-emerald-300">
              v1.5.3
            </span>
          </div>

          <ul class="space-y-2.5 text-slate-300 leading-relaxed">
            <li>
              <strong class="text-white">{{ isEn ? 'v1.5.x — Native Go Gateways, Coraza OWASP CRS v4, Rust eBPF/XDP & Alerting:' : 'v1.5.x — Passerelles Go Natives, Coraza OWASP CRS v4, Rust eBPF/XDP & Alerting :' }}</strong>
              {{ isEn
                ? '54.85 MiB total core footprint: Coraza WAF OWASP CRS v4 + REST API & ForwardAuth hardening, miekg/dns upstream resolver, CO-RE eBPF SIGKILL & XDP_DROP, and pluggable alerting (Slack/Discord/Teams/Email/SMS/Webhook).'
                : 'Empreinte cœur 54,85 Mo RAM : Coraza WAF OWASP CRS v4 + durcissement REST/ForwardAuth, résolveur DNS amont miekg/dns, eBPF CO-RE SIGKILL & XDP_DROP, et alerting multi-canaux (Slack/Discord/Teams/Email/SMS/Webhook).' }}
            </li>
            <li>
              <strong class="text-white">{{ isEn ? 'v1.4 — Multi-Server Cockpit, Per-Process RAPL, Diagnostics & 2D Topology:' : 'v1.4 — Cockpit Multi-Serveurs, RAPL par Processus, Diagnostic & Topologie 2D :' }}</strong>
              {{ isEn
                ? 'Global fleet ↔ per-server view, real Rust /proc & cgroup RAPL watts per process, continuous CERT-FR server posture board, and live interactive SVG flow topology.'
                : 'Vision parc global ↔ par serveur, attribution RAPL réelle par processus/conteneur, tableau continu de posture CERT-FR et topologie réseau SVG interactive temps réel.' }}
            </li>
            <li>
              <strong class="text-white">{{ isEn ? 'v1.3 (P1.5/P1.6) — Sovereign "Anti-Artex" Shield & Control Plane Lockdown:' : 'v1.3 (P1.5/P1.6) — Bouclier « Anti-Artex » & Verrouillage Control Plane :' }}</strong>
              {{ isEn
                ? 'Opaque 403 Stealth Block, Adaptive Tarpit, Canary Honeypot, OAST/LOTC DNS Sinkhole, Anti-BOLA/IDOR, BFF context-binding, and constant-time internal token auth.'
                : 'Mode 403 opaque, Tarpit adaptatif, Canary Honeypot, Sinkhole DNS OAST/LOTC, bouclier BOLA/IDOR, scellement BFF et authentification interne temps constant.' }}
            </li>
            <li>
              <strong class="text-white">{{ isEn ? 'Locks #1–#5 (P0/P1) — Edge/Egress Hardening, PQC Probe & CERT-FR:' : 'Verrous n°1–5 (P0/P1) — Durcissement Edge/Egress, Sonde PQC & CERT-FR :' }}</strong>
              {{ isEn
                ? 'DNS-to-IP allowlist (:5053), 3-pass canonicalizer, rate-limiting (429) & Auto-Jail, HTTP 431 caps, ML-KEM (FIPS 203) probe, and dual ANSSI CERT-FR RSS/JSON ingestion.'
                : 'Allowlist DNS-to-IP (:5053), canonisation 3 passes, Rate-Limiting (429) & Auto-Jail, plafonds HTTP 431, sonde ML-KEM (FIPS 203) et double flux CERT-FR (Alertes + Avis JSON).' }}
            </li>
          </ul>
        </div>

        <!-- Colonne 2 : Prochains Jalons P2 / P3 -->
        <div class="p-4 rounded-lg bg-slate-950/90 border border-slate-800 space-y-3">
          <div class="flex items-center justify-between pb-2.5 border-b border-slate-800">
            <span class="text-slate-200 font-semibold uppercase tracking-wider flex items-center gap-1.5">
              <AegisIcon name="layers" size="xs" class="text-emerald-400" />
              <span>{{ isEn ? 'UPCOMING MILESTONES (P2 & P3 ENTERPRISE ROADMAP)' : 'PROCHAINS JALONS (FEUILLE DE ROUTE P2 & P3)' }}</span>
            </span>
            <span class="px-2 py-0.5 rounded bg-amber-500/15 border border-amber-500/30 font-mono text-[10px] text-amber-300">
              P2 · P3
            </span>
          </div>

          <ul class="space-y-2.5 text-slate-300 leading-relaxed">
            <li>
              <strong class="text-white">{{ isEn ? 'Lock #7 (P2) — Post-Quantum Hybrid mTLS (X25519MLKEM768) & Signed Proofs:' : 'Verrou n°7 (P2) — Canal mTLS Post-Quantique (X25519MLKEM768) & Preuves Signées :' }}</strong>
              {{ isEn
                ? 'Native Go 1.25 / Rust rustls-post-quantum mTLS against HNDL + auditable signed PDF/JSON compliance reports (RAPL Joules/Watts + CERT-FR CVE + WAF proofs).'
                : 'mTLS hybride natif Go 1.25 / Rust rustls-post-quantum anti-HNDL + rapports PDF/JSON signés auditables (Joules/Watts RAPL + CVE CERT-FR + preuves WAF).' }}
            </li>
            <li>
              <strong class="text-white">{{ isEn ? 'Lock #8 (P3) — "Two-Door" AI Governance & Zero-Secret Egress (AI DLP):' : 'Verrou n°8 (P3) — Gouvernance IA « Two-Door » & Zero-Secret Egress (DLP IA) :' }}</strong>
              {{ isEn
                ? 'Inbound Prompt Injection guardrails + Zero-Secret Placeholder (zero API keys inside agent sandboxes, PII scrubbing & boundary injection).'
                : 'Garde-fous Prompt Injection en entrée + Zero-Secret Placeholder (zéro clé API dans les agents, anonymisation PII & injection en bordure).' }}
            </li>
            <li>
              <strong class="text-white">{{ isEn ? 'Lock #9 (P3) — Zero-Trust MCP Gateway & PQC AI Act Ledger (ML-DSA-65):' : 'Verrou n°9 (P3) — Passerelle MCP Zero-Trust & Registre AI Act PQC (ML-DSA-65) :' }}</strong>
              {{ isEn
                ? 'Per-identity MCP (tools/list, tools/call) filtering, host seccomp/eBPF sandboxing & immutable Ed25519 + ML-DSA-65 (FIPS 204) audit ledger.'
                : 'Filtrage granulaire MCP (tools/list, tools/call) par identité, sandboxing noyau seccomp/eBPF & registre immuable signé Ed25519 + ML-DSA-65 (FIPS 204).' }}
            </li>
            <li>
              <strong class="text-white">{{ isEn ? 'Lock #10 (P3) — Live Open-Source CTI Feeds & < 1B CPU Micro-SLMs:' : 'Verrou n°10 (P3) — Flux CTI Open-Source Temps Réel & Micro-SLM < 1B CPU :' }}</strong>
              {{ isEn
                ? 'Automated Abuse.ch / ThreatFox / CERT-FR / CISA KEV synchronization extending the delivered Qwen 0.5B / Nimble local egress engine.'
                : 'Synchronisation automatisée Abuse.ch / ThreatFox / CERT-FR / CISA KEV complétant le moteur local Qwen 0.5B / Nimble déjà livré.' }}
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
