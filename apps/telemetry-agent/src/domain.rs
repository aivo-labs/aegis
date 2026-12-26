use serde::{Deserialize, Serialize};

/// Consommation énergétique et ressources d'un processus ou conteneur individuel
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ProcessEnergy {
    pub pid: u32,
    pub name: String,
    pub cmdline: String,
    pub namespace: String,
    pub service: String,
    pub cpu_pct: f64,
    pub memory_mb: f64,
    pub power_watts: f64,
    pub share_pct: f64,
}

/// Composant logiciel critique détecté en lecture seule sur le serveur
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DetectedComponent {
    pub name: String,
    pub category: String,
    pub version: String,
    pub source: String,
}

/// Inventaire matériel/logiciel léger remonté par telemetry-agent pour la corrélation CVE continue
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct HostInventory {
    pub kernel_version: String,
    pub os_name: String,
    pub components: Vec<DetectedComponent>,
}

/// Posture de confinement noyau remontée par l'agent Rust (Verrou n°6C)
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KernelConfinementStatus {
    pub monitor_mode: String,
    pub btf_available: bool,
    pub kill_switch_enabled: bool,
    pub detected_spawns_total: u64,
    pub killed_shells_total: u64,
    pub xdp_attached: bool,
    pub xdp_interface: String,
    pub xdp_dropped_packets: u64,
}

/// Structure du payload de télémétrie énergétique transmis à l'API Aegis Gate
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct EnergyPayload {
    pub tenant_id: String,
    pub server_id: String,
    pub power_watts: f64,
    pub cpu_power_watts: f64,
    pub memory_power_watts: f64,
    pub cpu_usage_percent: f64,
    pub energy_joules_delta: f64,
    #[serde(default)]
    pub memory_used_mb: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub processes: Vec<ProcessEnergy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_inventory: Option<HostInventory>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel_confinement: Option<KernelConfinementStatus>,
}

impl EnergyPayload {
    /// Crée un nouveau payload en appliquant la ventilation CPU (70%) et Mémoire (30%)
    pub fn new(
        tenant_id: impl Into<String>,
        server_id: impl Into<String>,
        power_watts: f64,
        cpu_usage_percent: f64,
        elapsed_secs: f64,
    ) -> Self {
        let cpu_power_watts = power_watts * 0.70;
        let memory_power_watts = power_watts * 0.30;
        let energy_joules_delta = power_watts * elapsed_secs;

        Self {
            tenant_id: tenant_id.into(),
            server_id: server_id.into(),
            power_watts,
            cpu_power_watts,
            memory_power_watts,
            cpu_usage_percent,
            energy_joules_delta,
            memory_used_mb: 0,
            processes: Vec::new(),
            host_inventory: None,
            kernel_confinement: None,
        }
    }

    pub fn with_processes(mut self, processes: Vec<ProcessEnergy>, memory_used_mb: u64) -> Self {
        self.processes = processes;
        self.memory_used_mb = memory_used_mb;
        self
    }

    pub fn with_inventory(mut self, inventory: HostInventory) -> Self {
        self.host_inventory = Some(inventory);
        self
    }

    pub fn with_kernel_confinement(mut self, status: KernelConfinementStatus) -> Self {
        self.kernel_confinement = Some(status);
        self
    }
}

/// Résultat d'une mesure de puissance par un capteur
#[derive(Debug, Clone, PartialEq)]
pub struct PowerReading {
    pub power_watts: f64,
    pub source: &'static str,
}

impl PowerReading {
    pub fn new(power_watts: f64, source: &'static str) -> Self {
        Self { power_watts, source }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_energy_payload_calculation() {
        let payload = EnergyPayload::new("tenant-1", "srv-1", 100.0, 50.0, 2.0);

        assert_eq!(payload.tenant_id, "tenant-1");
        assert_eq!(payload.server_id, "srv-1");
        assert_eq!(payload.power_watts, 100.0);
        assert_eq!(payload.cpu_power_watts, 70.0);
        assert_eq!(payload.memory_power_watts, 30.0);
        assert_eq!(payload.cpu_usage_percent, 50.0);
        assert_eq!(payload.energy_joules_delta, 200.0);
    }
}
