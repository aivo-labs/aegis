---
title: Confinement Noyau (Rust eBPF / XDP & SIGKILL Optionnel)
description: Confinement hôte temps réel des processus et filtrage L3/L4 des paquets TCP malformés dans apps/telemetry-agent avec fallback /proc automatique.
---

Depuis **Aegis v1.5**, l'agent Rust (`apps/telemetry-agent`) combine la télémétrie énergétique matérielle RAPL avec un **confinement noyau côté hôte** conçu pour neutraliser les spawns de shells post-RCE et les scans TCP malformés — tout en se dégradant gracieusement dans les conteneurs non privilégiés.

## Auto-Détection des Capacités Noyau

Au démarrage, `KernelCapabilities::detect` vérifie sans erreur fatale :
- `/sys/kernel/btf/vmlinux` (support BTF pour eBPF CO-RE)
- `/sys/kernel/tracing/events/sched/sched_process_exec` (disponibilité TraceFS)
- Le champ `CapEff` dans `/proc/self/status` (`CAP_KILL`, `CAP_SYS_ADMIN`, `CAP_BPF`)
- La présence du bytecode compilé (`AEGIS_EBPF_OBJ_PATH`, par défaut `/etc/aegis/ebpf/aegis_kernel_guard.bpf.o`)

En conteneur Docker ou Kubernetes non privilégié, l'agent bascule automatiquement sur `ProcfsProcessMonitor` (avec déduplication `(child_pid, parent_pid)`).

## Kill-Switch `SIGKILL` Optionnel (`< 10 ms`)

Piloté par la variable `AEGIS_KILL_ROGUE_SHELL` :
- **`false` (défaut sûr — mode audit)** : détecte les shells enfants suspects lancés par un worker web (`php-fpm`, `nginx`, `node`, `java`, `gunicorn` → `sh`, `bash`, `nc`, `python3`…) et remonte une alerte critique sans interrompre les processus.
- **`true` (confinement actif)** : envoie un `SIGKILL` POSIX immédiat avec garde-fous infranchissables interdisant de cibler les PID `0`, `1` ou l'agent lui-même.

## Programme eBPF CO-RE (`sched_process_exec` & `XDP_DROP`)

Sur serveur bare-metal ou VM privilégiée, compilez `apps/telemetry-agent/ebpf/aegis_kernel_guard.bpf.c` via `make` :
- `SEC("tracepoint/sched/sched_process_exec")` : pousse les exécutions de processus dans un RingBuf BPF de 256 Ko.
- `SEC("xdp")` : rejette (`XDP_DROP`) les trames IPv4/TCP malformées (`IHL < 5`, `SYN+FIN`, `SYN+RST`, `NULL`, `XMAS`) au niveau du driver NIC avant l'allocation `sk_buff` lorsque `AEGIS_XDP_INTERFACE` est configurée.
