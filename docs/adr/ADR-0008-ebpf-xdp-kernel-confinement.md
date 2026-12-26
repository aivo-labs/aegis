# ADR-0008 : Confinement Noyau Rust (eBPF `sched_process_exec`, `SIGKILL` Optionnel & `XDP_DROP`) avec Fallback `/proc`

* **Statut** : **Accepté**
* **Date** : 2026-12-26
* **Décideurs** : Équipe Architecture Aegis & Aivo Labs
* **Périmètre** : `apps/telemetry-agent`, Sécurité Hôte & Noyau Linux

---

## 1. Contexte & Problématique

L'agent Rust `apps/telemetry-agent` surveillait initialement les spawns de shells suspects par des workers web via un scan `/proc` toutes les 5 secondes. Pour bloquer les chaînes d'exploitation rapides (post-RCE éphémères < 500 ms) et rejeter les paquets TCP malformés avant la pile réseau Linux, une intégration noyau (eBPF + XDP + `SIGKILL`) est nécessaire.

Toutefois, Aegis devant fonctionner aussi bien sur des **serveurs bare-metal / VM privilégiées** que dans des **conteneurs Docker/Kubernetes sans privilèges (`CAP_BPF` absent)**, un couplage rigide à eBPF bloquerait le déploiement dans de nombreux environnements.

---

## 2. Décision Architecturale

Nous adoptons une **architecture modulaire pilotée par des Traits Rust** avec auto-détection des capacités noyau et dégradation gracieuse :

1. **`ProcessMonitor` (`kernel_monitor.rs`)** : inspecte `/sys/kernel/btf/vmlinux`, TraceFS et `CapEff` (`/proc/self/status`). Si BTF + `CAP_BPF`/`CAP_SYS_ADMIN` + bytecode CO-RE sont présents, le mode eBPF `sched_process_exec` est activable ; sinon, bascule transparente sur `ProcfsProcessMonitor` (avec déduplication des PIDs).
2. **`ProcessEnforcer` (`enforcer.rs`)** :
   - `AEGIS_KILL_ROGUE_SHELL=false` (**défaut sûr**) → `AuditOnlyEnforcer` (détection & alerte SOC uniquement).
   - `AEGIS_KILL_ROGUE_SHELL=true` → `SigkillEnforcer` envoyant `SIGKILL` en `< 10 ms` avec garde-fous stricts interdisant de tuer les PID `0`, `1` ou le PID de l'agent lui-même.
3. **`NetworkFilter` (`xdp_filter.rs`) & Programme eBPF CO-RE (`ebpf/aegis_kernel_guard.bpf.c`)** :
   - Filtrage L3/L4 `XDP_DROP` optionnel (`AEGIS_XDP_INTERFACE`) rejetant les paquets IPv4/TCP malformés (`IHL < 5`, `SYN+FIN`, `SYN+RST`, `NULL`, `XMAS`).
4. **Visibilité Cockpit** : le statut `kernel_confinement` est remonté dans `EnergyPayload` à chaque tick.

---

## 3. Conséquences

* **Zéro friction de déploiement** : l'agent démarre systématiquement même sans privilèges root/BPF.
* **Sécurité par défaut** : aucun risque de faux positif destructif tant que l'administrateur n'active pas explicitement `AEGIS_KILL_ROGUE_SHELL=true`.
