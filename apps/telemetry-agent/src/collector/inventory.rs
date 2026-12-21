use crate::domain::{DetectedComponent, HostInventory, ProcessEnergy};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

/// Collecte un inventaire logiciel léger en lecture seule (noyau Linux, OS, composants critiques actifs).
/// Zéro privilège root requis : lit `/host/proc/sys/kernel/osrelease`, `/host/etc/os-release`
/// et corrèle les processus déjà échantillonnés pour identifier les services actifs.
pub fn collect_host_inventory(
    proc_roots: &[&str],
    processes: &[ProcessEnergy],
) -> HostInventory {
    let kernel_version = read_first_existing(
        &proc_roots
            .iter()
            .map(|r| format!("{}/sys/kernel/osrelease", r.trim_end_matches('/')))
            .collect::<Vec<_>>(),
    )
    .unwrap_or_else(|| "Linux".to_string());

    let os_name = read_os_pretty_name(&["/host/etc/os-release", "/etc/os-release"])
        .unwrap_or_else(|| "Linux Server".to_string());

    let components = detect_components_from_processes(&kernel_version, processes);

    HostInventory {
        kernel_version,
        os_name,
        components,
    }
}

fn read_first_existing(paths: &[String]) -> Option<String> {
    for p in paths {
        if Path::new(p).is_file() {
            if let Ok(content) = fs::read_to_string(p) {
                let trimmed = content.trim().to_string();
                if !trimmed.is_empty() {
                    return Some(trimmed);
                }
            }
        }
    }
    None
}

fn read_os_pretty_name(paths: &[&str]) -> Option<String> {
    for p in paths {
        if let Ok(content) = fs::read_to_string(p) {
            for line in content.lines() {
                if let Some(rest) = line.strip_prefix("PRETTY_NAME=") {
                    let clean = rest.trim().trim_matches('"').trim_matches('\'').to_string();
                    if !clean.is_empty() {
                        return Some(clean);
                    }
                }
            }
        }
    }
    None
}

/// Déduit la liste dédupliquée des composants logiciels critiques présents sur le serveur.
pub fn detect_components_from_processes(
    kernel_version: &str,
    processes: &[ProcessEnergy],
) -> Vec<DetectedComponent> {
    let mut found: BTreeMap<&'static str, DetectedComponent> = BTreeMap::new();

    if !kernel_version.is_empty() && kernel_version != "Linux" {
        found.insert(
            "Linux Kernel",
            DetectedComponent {
                name: "Linux Kernel".to_string(),
                category: "kernel".to_string(),
                version: kernel_version.to_string(),
                source: "procfs".to_string(),
            },
        );
    }

    let matchers: &[(&[&str], &'static str, &'static str)] = &[
        (&["keycloak", "kc.sh", "quarkus-run.jar"], "Keycloak", "iam"),
        (&["postgres", "timescaledb"], "PostgreSQL", "database"),
        (&["redis-server", "valkey"], "Redis", "database"),
        (&["mongod", "mongodb"], "MongoDB", "database"),
        (&["mysqld", "mariadbd"], "MySQL / MariaDB", "database"),
        (&["traefik"], "Traefik", "proxy"),
        (&["nginx"], "Nginx", "proxy"),
        (&["caddy"], "Caddy", "proxy"),
        (&["apache2", "httpd"], "Apache HTTP Server", "proxy"),
        (&["php-fpm", "php-cgi", "php "], "PHP", "runtime"),
        (&["node", "nodejs"], "Node.js", "runtime"),
        (&["python3", "python "], "Python", "runtime"),
        (&["dockerd", "containerd"], "Docker", "container"),
        (&["sshd", "openssh"], "OpenSSH", "system"),
        (&["gitlab"], "GitLab", "devops"),
        (&["drupal"], "Drupal", "cms"),
        (&["smbd", "samba"], "Samba", "system"),
        (&["ollama"], "Ollama", "ai"),
    ];

    for proc in processes {
        let hay = format!(
            "{} {} {}",
            proc.name.to_lowercase(),
            proc.cmdline.to_lowercase(),
            proc.service.to_lowercase()
        );
        for (patterns, canonical, category) in matchers {
            if found.contains_key(canonical) {
                continue;
            }
            if patterns.iter().any(|pat| hay.contains(pat)) {
                let version = extract_version_hint(&proc.cmdline).unwrap_or_else(|| "actif".to_string());
                found.insert(
                    canonical,
                    DetectedComponent {
                        name: (*canonical).to_string(),
                        category: (*category).to_string(),
                        version,
                        source: "process".to_string(),
                    },
                );
            }
        }
    }

    found.into_values().collect()
}

fn extract_version_hint(cmdline: &str) -> Option<String> {
    for token in cmdline.split(|c: char| c.is_whitespace() || c == '/' || c == ':' || c == '-') {
        let t = token.trim_start_matches('v');
        let parts: Vec<&str> = t.split('.').collect();
        if parts.len() >= 2
            && parts.len() <= 3
            && parts.iter().all(|p| !p.is_empty() && p.len() <= 4 && p.bytes().all(|b| b.is_ascii_digit()))
        {
            return Some(t.to_string());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_detect_components_from_processes() {
        let procs = vec![
            ProcessEnergy {
                pid: 10,
                name: "java".to_string(),
                cmdline: "java -jar /opt/keycloak/lib/quarkus-run.jar start".to_string(),
                namespace: "docker".to_string(),
                service: "keycloak".to_string(),
                cpu_pct: 5.0,
                memory_mb: 512.0,
                power_watts: 1.5,
                share_pct: 20.0,
            },
            ProcessEnergy {
                pid: 20,
                name: "php-fpm8.3".to_string(),
                cmdline: "php-fpm: master process (/etc/php/8.3/fpm/php-fpm.conf)".to_string(),
                namespace: "systemd".to_string(),
                service: "php8.3-fpm".to_string(),
                cpu_pct: 2.0,
                memory_mb: 120.0,
                power_watts: 0.6,
                share_pct: 10.0,
            },
        ];

        let comps = detect_components_from_processes("6.8.0-49-generic", &procs);
        assert!(comps.iter().any(|c| c.name == "Linux Kernel" && c.version == "6.8.0-49-generic"));
        assert!(comps.iter().any(|c| c.name == "Keycloak"));
        assert!(comps.iter().any(|c| c.name == "PHP" && c.version == "8.3"));
    }
}
