use crate::collector::composite::CompositePowerSensor;
use crate::collector::enforcer::{create_enforcer, EnforcementAction, ProcessEnforcer};
use crate::collector::kernel_monitor::{create_process_monitor, ProcessMonitor};
use crate::collector::processes::ProcessPowerCollector;
use crate::collector::xdp_filter::{create_network_filter, NetworkFilter};
use crate::collector::{CpuCollector, SensorContext};
use crate::config::AgentConfig;
use crate::domain::{EnergyPayload, KernelConfinementStatus};
use crate::publisher::TelemetryPublisher;
use std::time::{Duration, Instant};
use tokio::time::sleep;

/// Démon de télémétrie & confinement noyau orchestrant la boucle de mesure et publication
pub struct TelemetryDaemon {
    pub config: AgentConfig,
    pub cpu_collector: Box<dyn CpuCollector>,
    pub sensor: CompositePowerSensor,
    pub publisher: Box<dyn TelemetryPublisher>,
    pub process_collector: ProcessPowerCollector,
    pub process_monitor: Box<dyn ProcessMonitor>,
    pub enforcer: Box<dyn ProcessEnforcer>,
    pub network_filter: Box<dyn NetworkFilter>,
    pub detected_spawns_total: u64,
    pub killed_shells_total: u64,
}

impl TelemetryDaemon {
    pub fn new(
        config: AgentConfig,
        cpu_collector: Box<dyn CpuCollector>,
        sensor: CompositePowerSensor,
        publisher: Box<dyn TelemetryPublisher>,
    ) -> Self {
        let process_monitor = create_process_monitor(
            vec!["/host/proc".to_string(), "/proc".to_string()],
            &config.ebpf_obj_path,
        );
        let enforcer = create_enforcer(config.kill_rogue_shell);
        let network_filter = create_network_filter(config.xdp_interface.as_deref());

        Self {
            config,
            cpu_collector,
            sensor,
            publisher,
            process_collector: ProcessPowerCollector::default(),
            process_monitor,
            enforcer,
            network_filter,
            detected_spawns_total: 0,
            killed_shells_total: 0,
        }
    }

    /// Exécute un cycle unitaire de mesure, confinement noyau et publication (testable)
    pub async fn tick(
        &mut self,
        elapsed_secs: f64,
    ) -> Result<EnergyPayload, Box<dyn std::error::Error + Send + Sync>> {
        let cpu_usage = self.cpu_collector.get_usage_percent();

        let ctx = SensorContext {
            cpu_usage_percent: cpu_usage,
            elapsed_secs,
        };

        let (power_watts, engine_source) = self.sensor.read_measurement(&ctx).await;

        // Verrou n°6C : Détection eBPF / Fallback /proc + Confinement SIGKILL optionnel
        let shell_spawns = self.process_monitor.poll_events();
        for alert in &shell_spawns {
            self.detected_spawns_total += 1;
            match self.enforcer.enforce(alert) {
                EnforcementAction::Killed { latency_ms } => {
                    self.killed_shells_total += 1;
                    eprintln!(
                        "🛑 [CONFINEMENT KILLED {:.2}ms] Worker '{}' (PID {}) spawned '{}' (PID {}) -> SIGKILL envoyé | cmd='{}'",
                        latency_ms, alert.parent_comm, alert.parent_pid, alert.child_comm, alert.child_pid, alert.cmdline
                    );
                }
                EnforcementAction::DetectedOnly => {
                    eprintln!(
                        "🚨 [AUDIT HOST_SHELL_SPAWN] Worker '{}' (PID {}) spawned '{}' (PID {}) -> cmd='{}' (AEGIS_KILL_ROGUE_SHELL=false)",
                        alert.parent_comm, alert.parent_pid, alert.child_comm, alert.child_pid, alert.cmdline
                    );
                }
                EnforcementAction::SkippedProtectedPid => {
                    eprintln!(
                        "⚠️ [CONFINEMENT GUARDRAIL] PID protégé ({}) ignoré pour éviter tout arrêt système",
                        alert.child_pid
                    );
                }
                EnforcementAction::Failed(err) => {
                    eprintln!("⚠️ [CONFINEMENT ERROR] {}", err);
                }
            }
        }

        let xdp_stats = self.network_filter.stats();
        let kernel_status = KernelConfinementStatus {
            monitor_mode: self.process_monitor.mode().as_str().to_string(),
            btf_available: self.process_monitor.capabilities().btf_available,
            kill_switch_enabled: self.enforcer.is_kill_enabled(),
            detected_spawns_total: self.detected_spawns_total,
            killed_shells_total: self.killed_shells_total,
            xdp_attached: xdp_stats.attached,
            xdp_interface: xdp_stats.interface,
            xdp_dropped_packets: xdp_stats.dropped_packets,
        };

        // Phase v1.4 : Collecte réelle des processus actifs et ventilation RAPL par processus/conteneur
        let (processes, memory_used_mb) =
            self.process_collector
                .collect(&["/host/proc", "/proc"], power_watts, cpu_usage);

        // Phase v1.4 Brique 3 : Inventaire logiciel léger (noyau, OS, composants critiques actifs)
        let inventory = crate::collector::inventory::collect_host_inventory(
            &["/host/proc", "/proc"],
            &processes,
        );

        let payload = EnergyPayload::new(
            &self.config.tenant_id,
            &self.config.server_id,
            power_watts,
            cpu_usage,
            elapsed_secs,
        )
        .with_processes(processes, memory_used_mb)
        .with_inventory(inventory)
        .with_kernel_confinement(kernel_status);

        match self.publisher.publish(&payload).await {
            Ok(()) => {
                println!(
                    "✅ [Ingest OK] Total: {:.2}W ({}) | CPU: {:.1}% | RAM: {}Mo | Procs: {} | Delta Joules: {:.2}J | ShellSpawns: {} (Killed: {})",
                    payload.power_watts,
                    engine_source,
                    payload.cpu_usage_percent,
                    payload.memory_used_mb,
                    payload.processes.len(),
                    payload.energy_joules_delta,
                    shell_spawns.len(),
                    self.killed_shells_total
                );
            }
            Err(e) => {
                eprintln!("⚠️ [Ingest Warning] {}", e);
            }
        }

        Ok(payload)
    }

    /// Démarre la boucle infinie d'échantillonnage de la sonde
    pub async fn start(&mut self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        println!("🚀 [Aegis Gate] Agent de Télémétrie Énergétique (Rust v0.1.0)");
        println!(
            "📍 Client ID: {} | Server ID: {}",
            self.config.tenant_id, self.config.server_id
        );
        println!("⚡ Target Scaphandre: {}", self.config.scaphandre_url);
        println!("🔗 Target API Endpoint: {}", self.config.gate_api_url);

        let mut last_tick = Instant::now();

        loop {
            let elapsed_secs = last_tick.elapsed().as_secs_f64();
            last_tick = Instant::now();

            let _ = self.tick(elapsed_secs).await;

            sleep(Duration::from_secs(self.config.poll_interval_secs)).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collector::PowerSensor;
    use crate::collector::BoxFuture;
    use crate::publisher::PublishError;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    struct MockCpu(f64);
    impl CpuCollector for MockCpu {
        fn get_usage_percent(&self) -> f64 {
            self.0
        }
    }

    struct MockPower(f64);
    impl PowerSensor for MockPower {
        fn name(&self) -> &'static str {
            "MOCK_TEST"
        }
        fn read_power<'a>(&'a mut self, _ctx: &'a SensorContext) -> BoxFuture<'a, Option<f64>> {
            let val = self.0;
            Box::pin(async move { Some(val) })
        }
    }

    struct MockPublisher {
        calls: Arc<AtomicUsize>,
    }
    impl TelemetryPublisher for MockPublisher {
        fn publish<'a>(&'a self, _payload: &'a EnergyPayload) -> BoxFuture<'a, Result<(), PublishError>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Ok(()) })
        }
    }

    #[tokio::test]
    async fn test_daemon_tick() {
        let calls = Arc::new(AtomicUsize::new(0));
        let publisher = Box::new(MockPublisher {
            calls: Arc::clone(&calls),
        });
        let cpu = Box::new(MockCpu(40.0));
        let composite = CompositePowerSensor::new(vec![Box::new(MockPower(50.0))]);

        let mut daemon = TelemetryDaemon::new(
            AgentConfig::default(),
            cpu,
            composite,
            publisher,
        );

        let payload = daemon.tick(2.0).await.expect("tick should succeed");

        assert_eq!(payload.power_watts, 50.0);
        assert_eq!(payload.cpu_usage_percent, 40.0);
        assert_eq!(payload.energy_joules_delta, 100.0);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }
}
