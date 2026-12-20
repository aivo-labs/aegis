use crate::domain::ProcessEnergy;
use std::collections::HashMap;
use std::fs;
use std::path::Path;

/// Collecteur de consommation énergétique granulaire par processus et conteneur (/proc & cgroups).
/// Calcule les deltas de ticks CPU entre deux échantillons et ventile la puissance RAPL matérielle
/// selon la formule physique : 70% part CPU (proportionnelle aux ticks) + 30% part RAM (proportionnelle au RSS).
pub struct ProcessPowerCollector {
    prev_ticks: HashMap<u32, u64>,
    max_processes: usize,
}

impl Default for ProcessPowerCollector {
    fn default() -> Self {
        Self::new(40)
    }
}

impl ProcessPowerCollector {
    pub fn new(max_processes: usize) -> Self {
        Self {
            prev_ticks: HashMap::new(),
            max_processes: max_processes.max(5),
        }
    }

    /// Scanne les racines procfs candidates (`/host/proc`, `/proc`) et renvoie :
    /// `(liste des top processus triés par Watts décroissants, mémoire totale RSS en Mo)`.
    pub fn collect(
        &mut self,
        proc_roots: &[&str],
        total_power_watts: f64,
        total_cpu_usage_pct: f64,
    ) -> (Vec<ProcessEnergy>, u64) {
        let root = match proc_roots.iter().find(|r| Path::new(r).is_dir()) {
            Some(r) => *r,
            None => return (Vec::new(), 0),
        };

        let entries = match fs::read_dir(root) {
            Ok(e) => e,
            Err(_) => return (Vec::new(), 0),
        };

        struct RawProc {
            pid: u32,
            name: String,
            cmdline: String,
            namespace: String,
            service: String,
            ticks_delta: u64,
            memory_mb: f64,
        }

        let mut new_ticks_map: HashMap<u32, u64> = HashMap::new();
        let mut raw_procs: Vec<RawProc> = Vec::new();
        let mut total_ticks_delta: u64 = 0;
        let mut total_mem_mb: f64 = 0.0;

        for entry in entries.flatten() {
            let file_name = entry.file_name();
            let pid_str = match file_name.to_str() {
                Some(s) if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) => s,
                _ => continue,
            };
            let pid: u32 = match pid_str.parse() {
                Ok(p) => p,
                Err(_) => continue,
            };

            let proc_path = entry.path();
            let stat_str = match fs::read_to_string(proc_path.join("stat")) {
                Ok(s) => s,
                Err(_) => continue,
            };

            let (name, total_ticks) = match parse_proc_stat(&stat_str) {
                Some(v) => v,
                None => continue,
            };

            // Ignorer les threads noyau sans mémoire utilisateur (kworker, ksoftirqd, etc.)
            let mem_mb = fs::read_to_string(proc_path.join("statm"))
                .ok()
                .and_then(|s| parse_statm_rss_mb(&s))
                .unwrap_or(0.0);

            let cmdline_raw = fs::read_to_string(proc_path.join("cmdline")).unwrap_or_default();
            let cmdline = format_cmdline(&cmdline_raw, &name);

            // Filtrer les kernel threads purs (cmdline vide et RSS == 0)
            if cmdline_raw.is_empty() && mem_mb <= 0.01 {
                continue;
            }

            let prev = self.prev_ticks.get(&pid).copied().unwrap_or(total_ticks);
            let delta = total_ticks.saturating_sub(prev);
            new_ticks_map.insert(pid, total_ticks);

            let cgroup_raw = fs::read_to_string(proc_path.join("cgroup")).unwrap_or_default();
            let (namespace, service) = classify_cgroup(&cgroup_raw, &name, &cmdline);

            total_ticks_delta = total_ticks_delta.saturating_add(delta);
            total_mem_mb += mem_mb;

            raw_procs.push(RawProc {
                pid,
                name,
                cmdline,
                namespace,
                service,
                ticks_delta: delta,
                memory_mb: mem_mb,
            });
        }

        self.prev_ticks = new_ticks_map;

        if raw_procs.is_empty() {
            return (Vec::new(), 0);
        }

        let cpu_budget_watts = total_power_watts * 0.70;
        let ram_budget_watts = total_power_watts * 0.30;
        let proc_count = raw_procs.len() as f64;

        let mut results: Vec<ProcessEnergy> = raw_procs
            .into_iter()
            .map(|p| {
                let cpu_share = if total_ticks_delta > 0 {
                    p.ticks_delta as f64 / total_ticks_delta as f64
                } else if total_mem_mb > 0.0 {
                    // Premier tick (pas encore de delta CPU) : répartition initiale proportionnelle à la RAM
                    p.memory_mb / total_mem_mb
                } else {
                    1.0 / proc_count
                };

                let ram_share = if total_mem_mb > 0.0 {
                    p.memory_mb / total_mem_mb
                } else {
                    1.0 / proc_count
                };

                let watts = (cpu_budget_watts * cpu_share) + (ram_budget_watts * ram_share);
                let share_pct = if total_power_watts > 0.0 {
                    (watts / total_power_watts) * 100.0
                } else {
                    0.0
                };
                let cpu_pct = total_cpu_usage_pct * cpu_share;

                ProcessEnergy {
                    pid: p.pid,
                    name: p.name,
                    cmdline: p.cmdline,
                    namespace: p.namespace,
                    service: p.service,
                    cpu_pct: round2(cpu_pct),
                    memory_mb: round1(p.memory_mb),
                    power_watts: round3(watts),
                    share_pct: round2(share_pct),
                }
            })
            .collect();

        results.sort_by(|a, b| {
            b.power_watts
                .partial_cmp(&a.power_watts)
                .unwrap_or(std::cmp::Ordering::Equal)
        });

        if results.len() > self.max_processes {
            let remainder = results.split_off(self.max_processes);
            let rem_count = remainder.len();
            let rem_watts: f64 = remainder.iter().map(|r| r.power_watts).sum();
            let rem_cpu: f64 = remainder.iter().map(|r| r.cpu_pct).sum();
            let rem_mem: f64 = remainder.iter().map(|r| r.memory_mb).sum();
            let rem_share: f64 = remainder.iter().map(|r| r.share_pct).sum();

            results.push(ProcessEnergy {
                pid: 0,
                name: format!("autres ({} processus)", rem_count),
                cmdline: "Processus système et tâches de fond agrégés".to_string(),
                namespace: "host-system".to_string(),
                service: "host-background".to_string(),
                cpu_pct: round2(rem_cpu),
                memory_mb: round1(rem_mem),
                power_watts: round3(rem_watts),
                share_pct: round2(rem_share),
            });
        }

        (results, total_mem_mb.round() as u64)
    }
}

/// Parse `/proc/<pid>/stat` pour extraire `(comm, utime + stime)`.
/// Gère les noms de processus contenant des espaces ou des parenthèses.
pub fn parse_proc_stat(stat: &str) -> Option<(String, u64)> {
    let open = stat.find('(')?;
    let close = stat.rfind(')')?;
    if close <= open {
        return None;
    }
    let comm = stat[open + 1..close].trim().to_string();
    let rest = stat.get(close + 2..)?;
    let fields: Vec<&str> = rest.split_whitespace().collect();
    // Après "(comm) ", fields[0]=state (champ 3), fields[11]=utime (champ 14), fields[12]=stime (champ 15)
    if fields.len() < 13 {
        return None;
    }
    let utime: u64 = fields[11].parse().ok()?;
    let stime: u64 = fields[12].parse().ok()?;
    Some((comm, utime.saturating_add(stime)))
}

/// Parse `/proc/<pid>/statm` (2e champ = resident pages, 4 KiB par page standard Linux).
pub fn parse_statm_rss_mb(statm: &str) -> Option<f64> {
    let mut parts = statm.split_whitespace();
    let _size = parts.next()?;
    let resident_pages: u64 = parts.next()?.parse().ok()?;
    Some((resident_pages as f64 * 4096.0) / (1024.0 * 1024.0))
}

fn format_cmdline(raw: &str, fallback_name: &str) -> String {
    let cleaned = raw.replace('\0', " ").trim().to_string();
    if cleaned.is_empty() {
        return fallback_name.to_string();
    }
    if cleaned.len() > 140 {
        format!("{}…", &cleaned[..139])
    } else {
        cleaned
    }
}

/// Identifie le namespace (docker / kubernetes / aegis-system / systemd / host-system) et le nom de service.
pub fn classify_cgroup(cgroup: &str, name: &str, cmdline: &str) -> (String, String) {
    let lower_cmd = cmdline.to_lowercase();
    let lower_name = name.to_lowercase();

    // Détection des briques Aegis natives
    if lower_cmd.contains("aegis-backend")
        || lower_cmd.contains("gate-proxy")
        || lower_cmd.contains("egress-gateway")
        || lower_cmd.contains("telemetry-agent")
    {
        return ("aegis-system".to_string(), name.to_string());
    }

    for line in cgroup.lines() {
        if line.contains("kubepods") {
            return ("kube-system".to_string(), name.to_string());
        }
        if let Some(idx) = line.find("docker-") {
            let short_id: String = line[idx + 7..]
                .chars()
                .take_while(|c| c.is_ascii_hexdigit())
                .take(12)
                .collect();
            let svc = if !short_id.is_empty() {
                format!("{} (docker:{})", name, short_id)
            } else {
                name.to_string()
            };
            return ("docker".to_string(), svc);
        }
        if line.contains("/docker/") {
            if let Some(seg) = line.split("/docker/").nth(1) {
                let short_id: String = seg.chars().take(12).collect();
                return ("docker".to_string(), format!("{} (docker:{})", name, short_id));
            }
            return ("docker".to_string(), name.to_string());
        }
        if let Some(idx) = line.find("system.slice/") {
            let unit = line[idx + 13..].split('/').next().unwrap_or(name);
            let clean_unit = unit.trim_end_matches(".service");
            return ("systemd".to_string(), clean_unit.to_string());
        }
    }

    // Heuristique de regroupement propre pour les services courants
    if lower_name.contains("postgres") || lower_name.contains("timescale") {
        return ("database".to_string(), name.to_string());
    }
    if lower_name.contains("traefik") || lower_name.contains("nginx") || lower_name.contains("caddy") {
        return ("ingress".to_string(), name.to_string());
    }

    ("host-system".to_string(), name.to_string())
}

fn round1(v: f64) -> f64 {
    (v * 10.0).round() / 10.0
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

fn round3(v: f64) -> f64 {
    (v * 1000.0).round() / 1000.0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_proc_stat_handles_spaces_and_parens() {
        let line = "1234 (Web Content (1)) S 1 1234 1234 0 -1 4194304 100 0 0 0 250 50 0 0 20 0 4 0 100 1000 50";
        let (name, ticks) = parse_proc_stat(line).expect("should parse");
        assert_eq!(name, "Web Content (1)");
        assert_eq!(ticks, 300);
    }

    #[test]
    fn test_parse_statm_rss_mb() {
        // 25600 pages * 4096 bytes = 100 MiB
        let mb = parse_statm_rss_mb("50000 25600 1000 10 0 20000 0").expect("should parse");
        assert!((mb - 100.0).abs() < 0.01);
    }

    #[test]
    fn test_classify_cgroup() {
        let (ns, svc) = classify_cgroup(
            "0::/system.slice/docker-a1b2c3d4e5f67890.scope",
            "node",
            "node dist/server.js",
        );
        assert_eq!(ns, "docker");
        assert_eq!(svc, "node (docker:a1b2c3d4e5f6)");

        let (ns2, svc2) = classify_cgroup(
            "0::/system.slice/postgresql.service",
            "postgres",
            "/usr/lib/postgresql/bin/postgres",
        );
        assert_eq!(ns2, "systemd");
        assert_eq!(svc2, "postgresql");
    }
}
