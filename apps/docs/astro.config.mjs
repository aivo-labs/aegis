import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';

// https://astro.build/config
export default defineConfig({
  site: 'https://aegis.aivo.fr',
  base: '/docs',
  integrations: [
    starlight({
      title: 'Aegis Docs',
      logo: {
        src: './src/assets/logo.svg',
        alt: 'Aegis Logo',
        replacesTitle: false,
      },
      description: 'Official Aegis Documentation: Zero-Trust SOC & ESG Hardware Telemetry Compliant with RGESN / ANSSI / EFRAG.',
      defaultLocale: 'root',
      locales: {
        root: {
          label: '🇬🇧 English',
          lang: 'en',
        },
        fr: {
          label: '🇫🇷 Français',
          lang: 'fr',
        },
      },
      social: {
        github: 'https://github.com/aivo-labs/aegis',
      },
      editLink: {
        baseUrl: 'https://github.com/aivo-labs/aegis/edit/main/apps/docs/',
      },
      components: {
        ThemeSelect: './src/components/ThemeSelectWithVersion.astro',
      },
      customCss: [
        './src/styles/custom.css',
      ],
      sidebar: [
        {
          label: '🚀 Welcome',
          translations: {
            fr: '🚀 Bienvenue',
          },
          items: [
            { label: 'Introduction & Vision', link: '/docs/' },
            { label: 'Quickstart (2 min)', translations: { fr: 'Démarrage Rapide (2 min)' }, slug: 'quickstart' },
          ],
        },
        {
          label: '📦 Deployment Guides',
          translations: {
            fr: '📦 Guides de Déploiement',
          },
          items: [
            { label: 'Production Dokploy & Traefik (ForwardAuth)', translations: { fr: 'Production Dokploy & Traefik (ForwardAuth)' }, slug: 'guides/dokploy-traefik' },
            { label: 'Single-Server & VPS (Docker Compose)', translations: { fr: 'Mono-Serveur & VPS (Docker Compose)' }, slug: 'guides/vps' },
            { label: 'Bare-Metal Dedicated Server (Hardware RAPL)', translations: { fr: 'Serveur Dédié Bare-Metal (RAPL Physique)' }, slug: 'guides/baremetal' },
            { label: 'Kubernetes Cluster (Helm & Kepler eBPF)', translations: { fr: 'Cluster Kubernetes (Helm & Kepler eBPF)' }, slug: 'guides/kubernetes' },
            { label: 'Standalone Client Agent (1-Click Script)', translations: { fr: 'Agent Client Seul (Script 1-Clic)' }, slug: 'guides/agent' },
          ],
        },
        {
          label: '🛡️ Zero-Trust Security',
          translations: {
            fr: '🛡️ Sécurité Zero-Trust',
          },
          items: [
            { label: 'Ingress PEP (Coraza CRS v4 & Anti-Artex)', translations: { fr: 'Passerelle Ingress PEP (Coraza CRS v4 & Anti-Artex)' }, slug: 'security/ingress-pep' },
            { label: 'Egress Gateway (Go DNS Sinkhole & OAST)', translations: { fr: 'Passerelle Egress (Go DNS Sinkhole & OAST)' }, slug: 'security/egress-gateway' },
            { label: 'Kernel Confinement (Rust eBPF / XDP & SIGKILL)', translations: { fr: 'Confinement Noyau (Rust eBPF / XDP & SIGKILL)' }, slug: 'security/kernel-confinement' },
            { label: 'Real-Time Notifications (Slack, Email, SMS...)', translations: { fr: 'Notifications Temps Réel (Slack, Email, SMS...)' }, slug: 'security/notifications' },
            { label: 'Passive Scanner, Legal Mandate & PQC (ML-KEM)', translations: { fr: 'Scanner Passif, Mandat Légal & PQC (ML-KEM)' }, slug: 'security/passive-scanner' },
          ],
        },
        {
          label: '⚡ Energy & ESG Compliance',
          translations: {
            fr: '⚡ Énergie & Conformité ESG',
          },
          items: [
            { label: 'Physical Metering, Processes & VS Standard', translations: { fr: 'Mesure Physique, Processus & Norme VS' }, slug: 'esg/telemetry' },
          ],
        },
        {
          label: '🧪 Pentest & Testbench',
          translations: {
            fr: '🧪 Pentest & Banc d\'Essai',
          },
          items: [
            { label: 'Attack Simulation & Live Testing', translations: { fr: 'Simulation d\'Attaques & Tests Live' }, slug: 'pentest/banc-essai' },
          ],
        },
        {
          label: '📋 Releases & Versions',
          translations: {
            fr: '📋 Versions & Notes de Sortie',
          },
          items: [
            { label: 'v1.5 — Go Native, Coraza CRS v4 & Alerting', translations: { fr: 'v1.5 — Go Natif, Coraza CRS v4 & Alerting' }, slug: 'releases/v1-5' },
            { label: 'v1.4 — Multi-Server Cockpit & 2D Topology', translations: { fr: 'v1.4 — Cockpit Multi-Serveurs & Topologie 2D' }, slug: 'releases/v1-4' },
            { label: 'v1.3 — Anti-Artex Shield & P0 Hardening', translations: { fr: 'v1.3 — Bouclier Anti-Artex & Durcissement P0' }, slug: 'releases/v1-3' },
          ],
        },
      ],
    }),
  ],
});
