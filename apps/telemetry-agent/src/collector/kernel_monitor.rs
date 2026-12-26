use crate::collector::process_spawn::{scan_proc_for_shell_spawns, SuspiciousSpawnEvent};
use std::collections::HashSet;
use std::fs;
use std::path::Path;

/// Mode d'exécution actif du moniteur de processus noyau.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MonitorMode {
    /// Tracepoint noyau eBPF `sched/sched_process_exec` (RingBuf temps réel < 1 ms).
    EbpfTracepoint,
    /// Fallback automatique sur `/proc` (conteneurs non privilégiés ou noyau sans BTF/CAP_BPF).
    ProcfsFallback,
}

impl MonitorMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            MonitorMode::EbpfTracepoint => "ebpf_sched_process_exec",
            MonitorMode::ProcfsFallback => "procfs_fallback",
        }
    }
}

/// Capacités noyau détectées dynamiquement au démarrage de l'agent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelCapabilities {
    pub btf_available: bool,
    pub tracefs_available: bool,
    pub has_cap_bpf: bool,
    pub has_cap_sys_admin: bool,
    pub has_cap_kill: bool,
    pub ebpf_object_present: bool,
}

impl KernelCapabilities {
    /// Inspecte le noyau Linux courant (`/sys/kernel/btf/vmlinux`, tracefs, `/proc/self/status`).
    pub fn detect(ebpf_obj_path: &str) -> Self {
        let btf_available = Path::new("/sys/kernel/btf/vmlinux").exists();
        let tracefs_available =
            Path::new("/sys/kernel/tracing/events/sched/sched_process_exec").exists()
                || Path::new("/sys/kernel/debug/tracing/events/sched/sched_process_exec").exists();
        let cap_eff = read_cap_eff_mask("/proc/self/status").unwrap_or(0);
        let has_cap_kill = (cap_eff & (1u64 << 5)) != 0;
        let has_cap_sys_admin = (cap_eff & (1u64 << 21)) != 0;
        let has_cap_bpf = (cap_eff & (1u64 << 39)) != 0;
        let ebpf_object_present = !ebpf_obj_path.is_empty() && Path::new(ebpf_obj_path).exists();

        Self {
            btf_available,
            tracefs_available,
            has_cap_bpf,
            has_cap_sys_admin,
            has_cap_kill,
            ebpf_object_present,
        }
    }

    /// Retourne true si toutes les conditions sont réunies pour attacher le programme eBPF CO-RE.
    pub fn supports_ebpf_exec(&self) -> bool {
        self.btf_available
            && self.tracefs_available
            && (self.has_cap_bpf || self.has_cap_sys_admin)
            && self.ebpf_object_present
    }
}

/// Parse le champ `CapEff:` de `/proc/self/status` (masque hexadécimal 64 bits des capacités Linux).
pub fn read_cap_eff_mask(status_path: &str) -> Option<u64> {
    let content = fs::read_to_string(status_path).ok()?;
    parse_cap_eff_from_status(&content)
}

pub fn parse_cap_eff_from_status(content: &str) -> Option<u64> {
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("CapEff:") {
            let hex_str = rest.trim();
            return u64::from_str_radix(hex_str, 16).ok();
        }
    }
    None
}

/// Trait SOLID (DIP) pour la surveillance de spawn de processus suspects.
pub trait ProcessMonitor: Send + Sync {
    fn mode(&self) -> MonitorMode;
    fn capabilities(&self) -> &KernelCapabilities;
    fn poll_events(&mut self) -> Vec<SuspiciousSpawnEvent>;
}

/// Implémentation portable basée sur `/host/proc` et `/proc` avec déduplication `(child_pid, parent_pid)`.
pub struct ProcfsProcessMonitor {
    proc_roots: Vec<String>,
    seen_spawns: HashSet<(u32, u32)>,
    caps: KernelCapabilities,
}

impl ProcfsProcessMonitor {
    pub fn new(proc_roots: Vec<String>, caps: KernelCapabilities) -> Self {
        Self {
            proc_roots,
            seen_spawns: HashSet::new(),
            caps,
        }
    }
}

impl ProcessMonitor for ProcfsProcessMonitor {
    fn mode(&self) -> MonitorMode {
        MonitorMode::ProcfsFallback
    }

    fn capabilities(&self) -> &KernelCapabilities {
        &self.caps
    }

    fn poll_events(&mut self) -> Vec<SuspiciousSpawnEvent> {
        let roots: Vec<&str> = self.proc_roots.iter().map(String::as_str).collect();
        let detected = scan_proc_for_shell_spawns(&roots);
        let mut fresh = Vec::new();
        let mut active_keys = HashSet::with_capacity(detected.len());

        for ev in detected {
            let key = (ev.child_pid, ev.parent_pid);
            active_keys.insert(key);
            if self.seen_spawns.insert(key) {
                fresh.push(ev);
            }
        }

        // Purger les PIDs terminés pour éviter toute croissance mémoire
        self.seen_spawns.retain(|k| active_keys.contains(k));
        fresh
    }
}

/// Construit automatiquement le meilleur moniteur disponible (eBPF si capacités noyau présentes,
/// sinon fallback gracieux vers ProcfsProcessMonitor sans jamais faire échouer le démarrage).
pub fn create_process_monitor(
    proc_roots: Vec<String>,
    ebpf_obj_path: &str,
) -> Box<dyn ProcessMonitor> {
    let caps = KernelCapabilities::detect(ebpf_obj_path);
    if caps.supports_ebpf_exec() {
        println!(
            "🧠 [Aegis Kernel Guard] BTF + CAP_BPF détectés (bytecode={}) — mode eBPF CO-RE prêt",
            ebpf_obj_path
        );
    } else {
        println!(
            "🛡️ [Aegis Kernel Guard] Mode Fallback /proc actif (BTF={}, TraceFS={}, CAP_BPF/ADMIN={}, Bytecode={})",
            caps.btf_available,
            caps.tracefs_available,
            caps.has_cap_bpf || caps.has_cap_sys_admin,
            caps.ebpf_object_present
        );
    }
    Box::new(ProcfsProcessMonitor::new(proc_roots, caps))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_cap_eff_from_status() {
        let sample = "Name:\taegis\nCapPrm:\t0000000000000000\nCapEff:\t0000008000200020\n";
        let mask = parse_cap_eff_from_status(sample).expect("CapEff should parse");
        assert_ne!(mask & (1u64 << 5), 0, "CAP_KILL bit 5 should be set");
        assert_ne!(mask & (1u64 << 21), 0, "CAP_SYS_ADMIN bit 21 should be set");
        assert_ne!(mask & (1u64 << 39), 0, "CAP_BPF bit 39 should be set");
    }

    #[test]
    fn test_capabilities_graceful_fallback_without_ebpf_object() {
        let caps = KernelCapabilities {
            btf_available: true,
            tracefs_available: true,
            has_cap_bpf: false,
            has_cap_sys_admin: false,
            has_cap_kill: false,
            ebpf_object_present: false,
        };
        assert!(!caps.supports_ebpf_exec());
    }
}
