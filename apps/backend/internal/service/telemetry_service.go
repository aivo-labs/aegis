package service

import (
	"encoding/json"
	"fmt"
	"log"
	"math"
	"strings"

	"github.com/aivo-labs/aegis/backend/internal/database"
	"github.com/aivo-labs/aegis/backend/internal/domain"
	"github.com/aivo-labs/aegis/backend/internal/notify"
)

type TelemetryService struct {
	db                database.Store
	protectionService *ProtectionService
	defaultTenantID   string
	notifier          *notify.Dispatcher
}

func NewTelemetryService(db database.Store, protectionService *ProtectionService, defaultTenantID string) *TelemetryService {
	return &TelemetryService{
		db:                db,
		protectionService: protectionService,
		defaultTenantID:   defaultTenantID,
	}
}

func (s *TelemetryService) SetNotifier(dispatcher *notify.Dispatcher) {
	s.notifier = dispatcher
}

func (s *TelemetryService) IngestEnergy(t domain.EnergyTelemetry) error {
	if s.db == nil {
		return nil
	}
	tenantID := t.TenantID
	if tenantID == "" {
		tenantID = s.defaultTenantID
	}
	hostname := t.Hostname
	if hostname == "" {
		hostname = "aegis-sovereign-node"
	}
	ip := t.IPAddress
	if ip == "" {
		ip = "127.0.0.1"
	}

	provider := t.Provider
	if provider == "" {
		provider = "ovhcloud"
	}

	// 1. Recherche du nœud existant par (tenant_id, hostname)
	nodeRow, _ := s.db.QueryRow(fmt.Sprintf(
		"SELECT id FROM infrastructure_nodes WHERE tenant_id = %s AND hostname = %s LIMIT 1;",
		database.QuoteLiteral(tenantID),
		database.QuoteLiteral(hostname),
	))
	nodeID := ""
	if nodeRow != nil {
		nodeID = strings.TrimSpace(nodeRow.String("id"))
	}

	// 2. Si absent, upsert avec RETURNING id
	if nodeID == "" {
		nodeUpsertSQL := fmt.Sprintf(`
			INSERT INTO infrastructure_nodes (tenant_id, hostname, ip_address, provider, os_info, scaphandre_agent_version, status, updated_at)
			VALUES (%s, %s, %s, %s, 'Linux KVM VPS (Kernel /proc/stat & RAPL)', 'v4.3.0', 'active', CURRENT_TIMESTAMP)
			ON CONFLICT (tenant_id, hostname) DO UPDATE SET
				ip_address = EXCLUDED.ip_address,
				provider = EXCLUDED.provider,
				status = 'active',
				updated_at = CURRENT_TIMESTAMP
			RETURNING id;`,
			database.QuoteLiteral(tenantID),
			database.QuoteLiteral(hostname),
			database.QuoteLiteral(ip),
			database.QuoteLiteral(provider),
		)
		upsertRow, _ := s.db.QueryRow(nodeUpsertSQL)
		if upsertRow != nil {
			nodeID = strings.TrimSpace(upsertRow.String("id"))
		}
	}

	// 3. Secours : Chercher un nœud existant pour ce tenant
	if nodeID == "" {
		anyRow, _ := s.db.QueryRow(fmt.Sprintf(
			"SELECT id FROM infrastructure_nodes WHERE tenant_id = %s LIMIT 1;",
			database.QuoteLiteral(tenantID),
		))
		if anyRow != nil {
			nodeID = strings.TrimSpace(anyRow.String("id"))
		}
	}

	// 4. Secours : Chercher n'importe quel nœud dans la table
	if nodeID == "" {
		anyRow, _ := s.db.QueryRow("SELECT id FROM infrastructure_nodes LIMIT 1;")
		if anyRow != nil {
			nodeID = strings.TrimSpace(anyRow.String("id"))
		}
	}

	// 5. Secours ultime : Création d'un nœud par défaut garanti
	if nodeID == "" {
		nodeID = "00000000-0000-0000-0000-000000000002"
		_ = s.db.Exec(fmt.Sprintf(`
			INSERT INTO infrastructure_nodes (id, tenant_id, hostname, ip_address, provider, status, updated_at)
			VALUES ('%s', %s, 'aegis-sovereign-node', '127.0.0.1', 'ovhcloud', 'active', CURRENT_TIMESTAMP)
			ON CONFLICT DO NOTHING;`,
			nodeID,
			database.QuoteLiteral(tenantID),
		))
	}

	// Plafonnement strict du CPU entre 0.0 et 100.0% pour respecter la contrainte CHECK PostgreSQL
	cpuUtil := math.Max(0.0, math.Min(100.0, t.CPUUtilizationPct))

	// Mise à jour du snapshot temps réel des processus, de la RAM et de l'inventaire logiciel sur le nœud
	if t.HostInventory != nil {
		if invJSON, err := json.Marshal(t.HostInventory); err == nil {
			osDisplay := strings.TrimSpace(t.HostInventory.OSName)
			if t.HostInventory.KernelVersion != "" && t.HostInventory.KernelVersion != "Linux" {
				if osDisplay != "" {
					osDisplay = fmt.Sprintf("%s (Kernel %s)", osDisplay, t.HostInventory.KernelVersion)
				} else {
					osDisplay = fmt.Sprintf("Linux %s", t.HostInventory.KernelVersion)
				}
			}
			if len(osDisplay) > 95 {
				osDisplay = osDisplay[:95]
			}
			if osDisplay != "" {
				if err := s.db.Exec(fmt.Sprintf(`
					UPDATE infrastructure_nodes
					SET host_inventory = %s::jsonb,
					    os_info = %s,
					    updated_at = CURRENT_TIMESTAMP
					WHERE id = %s;`,
					database.QuoteLiteral(string(invJSON)),
					database.QuoteLiteral(osDisplay),
					database.QuoteLiteral(nodeID),
				)); err != nil {
					log.Printf("⚠️ [TelemetryService] Mise à jour host_inventory/os_info échouée pour %s: %v", nodeID, err)
				}
			} else {
				if err := s.db.Exec(fmt.Sprintf(`
					UPDATE infrastructure_nodes
					SET host_inventory = %s::jsonb,
					    updated_at = CURRENT_TIMESTAMP
					WHERE id = %s;`,
					database.QuoteLiteral(string(invJSON)),
					database.QuoteLiteral(nodeID),
				)); err != nil {
					log.Printf("⚠️ [TelemetryService] Mise à jour host_inventory échouée pour %s: %v", nodeID, err)
				}
			}
		}
	}

	if len(t.Processes) > 0 {
		if procsJSON, err := json.Marshal(t.Processes); err == nil {
			if err := s.db.Exec(fmt.Sprintf(`
				UPDATE infrastructure_nodes
				SET latest_processes = %s::jsonb,
				    latest_processes_at = CURRENT_TIMESTAMP,
				    memory_used_mb = %d,
				    status = 'active',
				    updated_at = CURRENT_TIMESTAMP
				WHERE id = %s;`,
				database.QuoteLiteral(string(procsJSON)),
				t.MemoryUsedMB,
				database.QuoteLiteral(nodeID),
			)); err != nil {
				log.Printf("⚠️ [TelemetryService] Mise à jour latest_processes échouée pour %s: %v", nodeID, err)
			}
		}
	} else if t.MemoryUsedMB > 0 {
		if err := s.db.Exec(fmt.Sprintf(`
			UPDATE infrastructure_nodes
			SET memory_used_mb = %d,
			    status = 'active',
			    updated_at = CURRENT_TIMESTAMP
			WHERE id = %s;`,
			t.MemoryUsedMB,
			database.QuoteLiteral(nodeID),
		)); err != nil {
			log.Printf("⚠️ [TelemetryService] Mise à jour memory_used_mb échouée pour %s: %v", nodeID, err)
		}
	}

	insertSQL := fmt.Sprintf(`
		INSERT INTO telemetry_energy_metrics (
			node_id, tenant_id, cpu_power_watts, ram_power_watts, energy_consumed_joules, cpu_utilization_pct, memory_used_mb, timestamp
		) VALUES (
			'%s', %s, %f, %f, %f, %f, %d, CURRENT_TIMESTAMP
		);`,
		nodeID,
		database.QuoteLiteral(tenantID),
		t.CPUPowerWatts,
		t.RAMPowerWatts,
		t.EnergyConsumedJoules,
		cpuUtil,
		t.MemoryUsedMB,
	)

	err := s.db.Exec(insertSQL)
	if err != nil {
		log.Printf("⚠️ [Telemetry Ingest Error] Échec insertion telemetry_energy_metrics: %v", err)
	}
	return err
}

func (s *TelemetryService) IngestIngress(t domain.IngressTelemetry) error {
	if s.db == nil {
		return nil
	}
	tenantID := t.TenantID
	if tenantID == "" {
		tenantID = s.defaultTenantID
	}
	clientIP := t.ClientIP
	if clientIP == "" {
		clientIP = "127.0.0.1"
	}

	metaJSON, _ := json.Marshal(t.Metadata)
	if len(metaJSON) == 0 {
		metaJSON = []byte("{}")
	}

	insertSQL := fmt.Sprintf(`
		INSERT INTO security_audit_logs (
			tenant_id, client_ip, user_agent, http_method, request_uri, decision, http_status_returned, latency_ms, metadata, timestamp
		) VALUES (
			%s, %s, %s, %s, %s, %s, %d, %f, %s::jsonb, CURRENT_TIMESTAMP
		);`,
		database.QuoteLiteral(tenantID),
		database.QuoteLiteral(clientIP),
		database.QuoteLiteral(t.UserAgent),
		database.QuoteLiteral(t.HTTPMethod),
		database.QuoteLiteral(t.RequestURI),
		database.QuoteLiteral(t.Decision),
		t.HTTPStatusReturned,
		t.LatencyMs,
		database.QuoteLiteral(string(metaJSON)),
	)

	err := s.db.Exec(insertSQL)
	if err != nil {
		return err
	}

	// Auto-ban si seuil d'attaques dépassé (les simulations et flux auth ne déclenchent jamais d'auto-ban)
	isSimulated := false
	if t.Metadata != nil {
		if sim, ok := t.Metadata["simulated"].(bool); ok && sim {
			isSimulated = true
		}
	}
	isAuthRoute := strings.HasPrefix(t.RequestURI, "/api/auth/")
	if !isSimulated && !isAuthRoute && t.Decision == "BLOCK" && clientIP != "127.0.0.1" && clientIP != "" {
		s.checkAutoBan(clientIP, t.ThreatType)
	}

	if !isSimulated && s.notifier != nil && t.Decision == "BLOCK" {
		sev := notify.ParseSeverity(t.Severity)
		s.notifier.Dispatch(notify.AlertEvent{
			Source:     "INGRESS_WAF",
			Severity:   sev,
			Title:      fmt.Sprintf("Attaque Ingress Bloquée (%s)", t.ThreatType),
			Summary:    fmt.Sprintf("%s %s depuis %s — HTTP %d (%s)", t.HTTPMethod, t.RequestURI, clientIP, t.HTTPStatusReturned, t.MatchedPattern),
			ThreatType: t.ThreatType,
			ClientIP:   clientIP,
			Target:     t.RequestURI,
			Action:     t.Decision,
		})
	}

	return nil
}

func (s *TelemetryService) IngestEgress(t domain.EgressTelemetry) error {
	if s.db == nil {
		return nil
	}
	tenantID := t.TenantID
	if tenantID == "" {
		tenantID = s.defaultTenantID
	}
	clientIP := t.ClientIP
	if clientIP == "" {
		clientIP = "127.0.0.1"
	}

	metaJSON, _ := json.Marshal(t.Metadata)
	if len(metaJSON) == 0 {
		metaJSON = []byte("{}")
	}

	insertSQL := fmt.Sprintf(`
		INSERT INTO egress_security_logs (
			tenant_id, client_ip, fqdn, domain_entropy, action, threat_type, confidence, latency_ms, metadata, timestamp
		) VALUES (
			%s, %s, %s, %f, %s, %s, %f, %f, %s::jsonb, CURRENT_TIMESTAMP
		);`,
		database.QuoteLiteral(tenantID),
		database.QuoteLiteral(clientIP),
		database.QuoteLiteral(t.FQDN),
		t.DomainEntropy,
		database.QuoteLiteral(t.Action),
		database.QuoteLiteral(t.ThreatType),
		t.Confidence,
		t.LatencyMs,
		database.QuoteLiteral(string(metaJSON)),
	)

	err := s.db.Exec(insertSQL)
	if err == nil && s.notifier != nil && (t.Action == "BLOCK" || t.Action == "QUARANTINE") {
		isSimulated := false
		if t.Metadata != nil {
			if sim, ok := t.Metadata["simulated"].(bool); ok && sim {
				isSimulated = true
			}
		}
		if !isSimulated {
			s.notifier.Dispatch(notify.AlertEvent{
				Source:     "EGRESS_DNS",
				Severity:   notify.SeverityCritical,
				Title:      fmt.Sprintf("Exfiltration Egress Bloquée (%s)", t.ThreatType),
				Summary:    fmt.Sprintf("FQDN %s depuis %s neutralisé (Entropie=%.2f, Confiance=%.2f)", t.FQDN, clientIP, t.DomainEntropy, t.Confidence),
				ThreatType: t.ThreatType,
				ClientIP:   clientIP,
				Target:     t.FQDN,
				Action:     t.Action,
			})
		}
	}
	return err
}

func isPrivateOrLoopbackIP(ip string) bool {
	if ip == "" || ip == "127.0.0.1" || ip == "::1" || ip == "localhost" {
		return true
	}
	if strings.HasPrefix(ip, "172.17.") || strings.HasPrefix(ip, "172.18.") || strings.HasPrefix(ip, "172.19.") || strings.HasPrefix(ip, "172.20.") || strings.HasPrefix(ip, "10.") || strings.HasPrefix(ip, "192.168.") {
		return true
	}
	return false
}

func (s *TelemetryService) checkAutoBan(clientIP, threatType string) {
	if s.db == nil || s.protectionService == nil || isPrivateOrLoopbackIP(clientIP) {
		return
	}
	retentionCfg, _ := s.protectionService.GetRetention()
	threshold := retentionCfg.AutoBanThreshold
	if threshold <= 0 {
		threshold = 3
	}

	row, err := s.db.QueryRow(fmt.Sprintf(`
		SELECT COUNT(*) AS block_count
		FROM security_audit_logs
		WHERE client_ip = %s AND decision = 'BLOCK' AND timestamp >= NOW() - INTERVAL '1 hour';`,
		database.QuoteLiteral(clientIP),
	))
	if err == nil && row.Int("block_count") >= threshold {
		reason := fmt.Sprintf("Auto-Ban heuristique : %d attaques critiques interceptées en 1h (%s)", row.Int("block_count"), threatType)
		_ = s.protectionService.AddBan(clientIP, reason, "AUTO_BAN_HEURISTIC", 99)
	}
}
