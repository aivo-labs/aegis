use serde::{Deserialize, Serialize};
use std::path::Path;

/// Verdict d'inspection L3/L4 sur une trame Ethernet / IPv4 / TCP (parité avec le programme XDP C).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MalformedPacketVerdict {
    Pass,
    Drop(&'static str),
}

/// Compteurs et statut du filtre XDP_DROP exposés dans la télémétrie de l'agent.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct XdpStats {
    pub interface: String,
    pub attached: bool,
    pub mode: String,
    pub dropped_packets: u64,
}

/// Trait SOLID (ISP) pour le filtrage réseau bas-niveau (XDP_DROP vs Noop).
pub trait NetworkFilter: Send + Sync {
    fn stats(&self) -> XdpStats;
}

/// Implémentation inactive utilisée lorsque AEGIS_XDP_INTERFACE n'est pas configurée
/// ou lorsque l'agent tourne en conteneur non privilégié.
#[derive(Debug)]
pub struct NoopNetworkFilter {
    interface: String,
    reason: String,
}

impl NoopNetworkFilter {
    pub fn new(interface: impl Into<String>, reason: impl Into<String>) -> Self {
        Self {
            interface: interface.into(),
            reason: reason.into(),
        }
    }
}

impl NetworkFilter for NoopNetworkFilter {
    fn stats(&self) -> XdpStats {
        XdpStats {
            interface: self.interface.clone(),
            attached: false,
            mode: self.reason.clone(),
            dropped_packets: 0,
        }
    }
}

/// Valide une trame Ethernet brute (IPv4 + TCP) selon la politique exacte du programme `aegis_kernel_guard.bpf.c` :
/// - Rejette les en-têtes IPv4 malformés (`IHL < 5`)
/// - Rejette les scans & paquets TCP malformés : `SYN+FIN`, `SYN+RST`, `NULL` (flags == 0), `XMAS` (FIN+PSH+URG)
pub fn inspect_ipv4_tcp_frame(frame: &[u8]) -> MalformedPacketVerdict {
    // 14 octets Ethernet minimum
    if frame.len() < 14 {
        return MalformedPacketVerdict::Pass;
    }
    let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    if ethertype != 0x0800 {
        return MalformedPacketVerdict::Pass; // Non-IPv4
    }

    let ip = &frame[14..];
    if ip.len() < 20 {
        return MalformedPacketVerdict::Drop("IPV4_TRUNCATED_HEADER");
    }

    let version = ip[0] >> 4;
    let ihl = (ip[0] & 0x0F) as usize;
    if version != 4 || ihl < 5 {
        return MalformedPacketVerdict::Drop("IPV4_INVALID_IHL");
    }

    let ip_hdr_len = ihl * 4;
    if ip.len() < ip_hdr_len {
        return MalformedPacketVerdict::Drop("IPV4_TRUNCATED_OPTIONS");
    }

    let proto = ip[9];
    if proto != 6 {
        return MalformedPacketVerdict::Pass; // Non-TCP
    }

    let tcp = &ip[ip_hdr_len..];
    if tcp.len() < 20 {
        return MalformedPacketVerdict::Drop("TCP_TRUNCATED_HEADER");
    }

    let flags = tcp[13];
    const FIN: u8 = 0x01;
    const SYN: u8 = 0x02;
    const RST: u8 = 0x04;
    const PSH: u8 = 0x08;
    const URG: u8 = 0x20;

    if flags == 0 {
        return MalformedPacketVerdict::Drop("TCP_NULL_SCAN");
    }
    if (flags & SYN) != 0 && (flags & FIN) != 0 {
        return MalformedPacketVerdict::Drop("TCP_SYN_FIN_MALFORMED");
    }
    if (flags & SYN) != 0 && (flags & RST) != 0 {
        return MalformedPacketVerdict::Drop("TCP_SYN_RST_MALFORMED");
    }
    if (flags & (FIN | PSH | URG)) == (FIN | PSH | URG) {
        return MalformedPacketVerdict::Drop("TCP_XMAS_SCAN");
    }

    MalformedPacketVerdict::Pass
}

/// Initialise le filtre réseau XDP selon `AEGIS_XDP_INTERFACE` avec dégradation gracieuse.
pub fn create_network_filter(xdp_interface: Option<&str>) -> Box<dyn NetworkFilter> {
    match xdp_interface.map(str::trim).filter(|s| !s.is_empty()) {
        None => Box::new(NoopNetworkFilter::new("", "disabled")),
        Some(iface) => {
            let sys_iface = format!("/sys/class/net/{}/operstate", iface);
            if !Path::new(&sys_iface).exists() {
                eprintln!(
                    "⚠️ [Aegis XDP] Interface '{}' introuvable ({}) — mode dégradé Noop",
                    iface, sys_iface
                );
                return Box::new(NoopNetworkFilter::new(iface, "interface_not_found"));
            }
            Box::new(NoopNetworkFilter::new(iface, "xdp_standby_unprivileged"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_ipv4_tcp_frame(ihl: u8, tcp_flags: u8) -> Vec<u8> {
        let mut frame = vec![0u8; 14 + 20 + 20];
        // EtherType IPv4 (0x0800)
        frame[12] = 0x08;
        frame[13] = 0x00;
        // IPv4 version=4, IHL
        frame[14] = (4 << 4) | (ihl & 0x0F);
        // Protocol = TCP (6)
        frame[14 + 9] = 6;
        // TCP flags at offset 14 + 20 + 13
        frame[14 + 20 + 13] = tcp_flags;
        frame
    }

    #[test]
    fn test_legitimate_syn_passes() {
        let syn_frame = build_ipv4_tcp_frame(5, 0x02);
        assert_eq!(inspect_ipv4_tcp_frame(&syn_frame), MalformedPacketVerdict::Pass);
    }

    #[test]
    fn test_malformed_tcp_flags_dropped() {
        // SYN + FIN
        assert_eq!(
            inspect_ipv4_tcp_frame(&build_ipv4_tcp_frame(5, 0x03)),
            MalformedPacketVerdict::Drop("TCP_SYN_FIN_MALFORMED")
        );
        // SYN + RST
        assert_eq!(
            inspect_ipv4_tcp_frame(&build_ipv4_tcp_frame(5, 0x06)),
            MalformedPacketVerdict::Drop("TCP_SYN_RST_MALFORMED")
        );
        // NULL scan
        assert_eq!(
            inspect_ipv4_tcp_frame(&build_ipv4_tcp_frame(5, 0x00)),
            MalformedPacketVerdict::Drop("TCP_NULL_SCAN")
        );
        // XMAS scan (FIN+PSH+URG)
        assert_eq!(
            inspect_ipv4_tcp_frame(&build_ipv4_tcp_frame(5, 0x29)),
            MalformedPacketVerdict::Drop("TCP_XMAS_SCAN")
        );
        // Invalid IPv4 IHL < 5
        assert_eq!(
            inspect_ipv4_tcp_frame(&build_ipv4_tcp_frame(3, 0x02)),
            MalformedPacketVerdict::Drop("IPV4_INVALID_IHL")
        );
    }
}
