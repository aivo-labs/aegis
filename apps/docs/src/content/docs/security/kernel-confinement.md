---
title: Kernel Confinement (Rust eBPF / XDP & Optional SIGKILL)
description: Real-time host process confinement and L3/L4 malformed TCP filtering in apps/telemetry-agent with automatic /proc fallback.
---

Starting in **Aegis v1.5**, the Rust agent (`apps/telemetry-agent`) combines hardware RAPL energy metering with **host-level kernel confinement** designed to neutralize post-RCE web-worker shell spawns and malformed TCP scans — while degrading gracefully in unprivileged containers.

## Automatic Kernel Capability Detection

At startup, `KernelCapabilities::detect` inspects:
- `/sys/kernel/btf/vmlinux` (BTF support for CO-RE eBPF)
- `/sys/kernel/tracing/events/sched/sched_process_exec` (TraceFS availability)
- `CapEff` in `/proc/self/status` (`CAP_KILL`, `CAP_SYS_ADMIN`, `CAP_BPF`)
- Presence of the compiled eBPF object (`AEGIS_EBPF_OBJ_PATH`, default `/etc/aegis/ebpf/aegis_kernel_guard.bpf.o`)

When running in unprivileged Docker or Kubernetes pods, the agent automatically switches to `ProcfsProcessMonitor` (with `(child_pid, parent_pid)` deduplication) without failing startup.

## Optional `SIGKILL` Kill-Switch (`< 10 ms`)

Controlled via `AEGIS_KILL_ROGUE_SHELL`:
- **`false` (default — safe audit mode)**: detects unauthorized web-worker child shells (`php-fpm`, `nginx`, `node`, `java`, `gunicorn` spawning `sh`, `bash`, `nc`, `python3`...) and reports critical SOC alerts without terminating processes.
- **`true` (active confinement)**: sends immediate POSIX `SIGKILL` with strict safety guardrails that **never** target PID `0`, PID `1`, or the agent's own PID.

## eBPF CO-RE Program (`sched_process_exec` & `XDP_DROP`)

For privileged bare-metal or VM deployments, compile `apps/telemetry-agent/ebpf/aegis_kernel_guard.bpf.c` with `make`:
- `SEC("tracepoint/sched/sched_process_exec")`: streams process executions into a 256 KB BPF ring buffer.
- `SEC("xdp")`: drops malformed IPv4/TCP frames (`IHL < 5`, `SYN+FIN`, `SYN+RST`, `NULL`, `XMAS`) at the NIC driver level before `sk_buff` allocation when `AEGIS_XDP_INTERFACE` is set.
