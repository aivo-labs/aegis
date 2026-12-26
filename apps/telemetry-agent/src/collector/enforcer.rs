use crate::collector::process_spawn::SuspiciousSpawnEvent;
use std::time::Instant;

/// Résultat d'une action de confinement sur un processus enfant suspect.
#[derive(Debug, Clone, PartialEq)]
pub enum EnforcementAction {
    /// Mode audit uniquement (AEGIS_KILL_ROGUE_SHELL=false) : alerte remontée sans tuer le processus.
    DetectedOnly,
    /// Processus neutralisé par SIGKILL avec mesure de latence en millisecondes.
    Killed { latency_ms: f64 },
    /// Garde-fou déclenché : PID système critique (0, 1, ou l'agent lui-même) jamais tué.
    SkippedProtectedPid,
    /// Échec système lors de l'envoi du signal (ex: processus déjà terminé ou permissions insuffisantes).
    Failed(String),
}

/// Trait SOLID (Strategy / DIP) permettant d'interchanger le mode audit et le Kill-Switch actif.
pub trait ProcessEnforcer: Send + Sync {
    fn is_kill_enabled(&self) -> bool;
    fn enforce(&self, event: &SuspiciousSpawnEvent) -> EnforcementAction;
}

/// Implémentation par défaut sûre (AEGIS_KILL_ROGUE_SHELL=false) : journalisation & alerte SOC uniquement.
#[derive(Debug, Default)]
pub struct AuditOnlyEnforcer;

impl ProcessEnforcer for AuditOnlyEnforcer {
    fn is_kill_enabled(&self) -> bool {
        false
    }

    fn enforce(&self, _event: &SuspiciousSpawnEvent) -> EnforcementAction {
        EnforcementAction::DetectedOnly
    }
}

/// Implémentation active (AEGIS_KILL_ROGUE_SHELL=true) : envoie SIGKILL < 10 ms au shell rogue
/// avec garde-fous stricts contre l'auto-destruction ou l'arrêt d'init (PID 1).
#[derive(Debug)]
pub struct SigkillEnforcer {
    self_pid: u32,
}

impl Default for SigkillEnforcer {
    fn default() -> Self {
        Self {
            self_pid: std::process::id(),
        }
    }
}

impl SigkillEnforcer {
    pub fn with_self_pid(self_pid: u32) -> Self {
        Self { self_pid }
    }

    /// Vérifie si le PID cible est protégé par les garde-fous de sécurité.
    pub fn is_protected_pid(&self, pid: u32) -> bool {
        pid <= 1 || pid == self.self_pid
    }
}

impl ProcessEnforcer for SigkillEnforcer {
    fn is_kill_enabled(&self) -> bool {
        true
    }

    fn enforce(&self, event: &SuspiciousSpawnEvent) -> EnforcementAction {
        if self.is_protected_pid(event.child_pid) {
            return EnforcementAction::SkippedProtectedPid;
        }

        let start = Instant::now();
        let res = unsafe { libc::kill(event.child_pid as libc::pid_t, libc::SIGKILL) };
        let latency_ms = (start.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0;

        if res == 0 {
            EnforcementAction::Killed { latency_ms }
        } else {
            let err = std::io::Error::last_os_error();
            EnforcementAction::Failed(format!("kill({}, SIGKILL) failed: {}", event.child_pid, err))
        }
    }
}

/// Fabrique l'enforcer approprié selon la configuration AEGIS_KILL_ROGUE_SHELL.
pub fn create_enforcer(kill_rogue_shell: bool) -> Box<dyn ProcessEnforcer> {
    if kill_rogue_shell {
        Box::new(SigkillEnforcer::default())
    } else {
        Box::new(AuditOnlyEnforcer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_event(child_pid: u32) -> SuspiciousSpawnEvent {
        SuspiciousSpawnEvent {
            child_pid,
            child_comm: "sh".to_string(),
            parent_pid: 4200,
            parent_comm: "php-fpm".to_string(),
            cmdline: "/bin/sh -i".to_string(),
            threat_type: "HOST_WEB_WORKER_SHELL_SPAWN".to_string(),
        }
    }

    #[test]
    fn test_audit_only_enforcer_never_kills() {
        let enforcer = AuditOnlyEnforcer;
        assert!(!enforcer.is_kill_enabled());
        assert_eq!(enforcer.enforce(&sample_event(999999)), EnforcementAction::DetectedOnly);
    }

    #[test]
    fn test_sigkill_enforcer_protects_pid_0_1_and_self() {
        let enforcer = SigkillEnforcer::with_self_pid(7777);
        assert!(enforcer.is_kill_enabled());
        assert_eq!(enforcer.enforce(&sample_event(0)), EnforcementAction::SkippedProtectedPid);
        assert_eq!(enforcer.enforce(&sample_event(1)), EnforcementAction::SkippedProtectedPid);
        assert_eq!(enforcer.enforce(&sample_event(7777)), EnforcementAction::SkippedProtectedPid);
    }

    #[test]
    fn test_sigkill_enforcer_handles_nonexistent_pid_gracefully() {
        let enforcer = SigkillEnforcer::default();
        match enforcer.enforce(&sample_event(999_999_999)) {
            EnforcementAction::Failed(msg) => assert!(msg.contains("SIGKILL")),
            other => panic!("expected Failed for nonexistent PID, got {:?}", other),
        }
    }
}
