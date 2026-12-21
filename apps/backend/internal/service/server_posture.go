package service

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/aivo-labs/aegis/backend/internal/database"
	"github.com/aivo-labs/aegis/backend/internal/domain"
)

var urlExtractRegex = regexp.MustCompile(`https?://[^\s\)]+`)

// ServerUpdateItem décrit un élément concret à mettre à jour sur un serveur (corrélation inventaire ↔ CERT-FR).
type ServerUpdateItem struct {
	CVEID            string `json:"cve_id"`
	Component        string `json:"component"`
	DetectedVersion  string `json:"detected_version"`
	Severity         string `json:"severity"`
	CVSS             string `json:"cvss"`
	Title            string `json:"title"`
	AffectedVersions string `json:"affected_versions"`
	Remediation      string `json:"remediation"`
	CoverageStatus   string `json:"coverage_status"`
	BlockedByAegis   bool   `json:"blocked_by_aegis"`
	AdvisoryURL      string `json:"advisory_url,omitempty"`
	PublishedAt      string `json:"published_at,omitempty"`
}

// ServerDomainPosture résume le dernier audit passif continu d'un domaine lié à un serveur.
type ServerDomainPosture struct {
	Domain        string  `json:"domain"`
	SecurityScore int     `json:"security_score"`
	SecurityGrade string  `json:"security_grade"`
	EcoScore      float64 `json:"eco_score"`
	EcoGrade      string  `json:"eco_grade"`
	PQCReady      bool    `json:"pqc_ready"`
	CVECount      int     `json:"cve_count"`
	ScannedAt     string  `json:"scanned_at"`
}

// ServerPostureReport agrège la santé, l'inventaire et les mises à jour en direct d'un serveur enrôlé.
type ServerPostureReport struct {
	NodeID           string                     `json:"node_id"`
	Hostname         string                     `json:"hostname"`
	IP               string                     `json:"ip"`
	Provider         string                     `json:"provider"`
	OSInfo           string                     `json:"os_info"`
	KernelVersion    string                     `json:"kernel_version"`
	Status           string                     `json:"status"`
	HealthScore      int                        `json:"health_score"`
	PostureStatus    string                     `json:"posture_status"` // UP_TO_DATE, UPDATES_RECOMMENDED, ACTION_REQUIRED
	Components       []domain.DetectedComponent `json:"components"`
	UpdatesRequired  []ServerUpdateItem         `json:"updates_required"`
	CriticalUpdates  int                        `json:"critical_updates"`
	HighUpdates      int                        `json:"high_updates"`
	MonitoredDomains []string                   `json:"monitored_domains"`
	DomainsPosture   []ServerDomainPosture      `json:"domains_posture"`
	LastSeenAt       string                     `json:"last_seen_at"`
}

// SetCveService injecte le service CVE (CERT-FR + catalogue) pour la corrélation temps réel par serveur.
func (s *AuditService) SetCveService(cveSvc *CveService) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cveService = cveSvc
}

// StartBackgroundScheduler exécute périodiquement les audits passifs des domaines surveillés par serveur
// et la synchronisation CERT-FR afin que les diagnostics restent toujours à jour sans action manuelle.
func (s *AuditService) StartBackgroundScheduler(defaultTenantID string) {
	go func() {
		// Premier passage léger 45s après le démarrage
		timer := time.NewTimer(45 * time.Second)
		defer timer.Stop()
		<-timer.C
		s.runContinuousMaintenancePass(defaultTenantID)

		ticker := time.NewTicker(15 * time.Minute)
		defer ticker.Stop()
		for range ticker.C {
			s.runContinuousMaintenancePass(defaultTenantID)
		}
	}()
}

func (s *AuditService) runContinuousMaintenancePass(defaultTenantID string) {
	s.mu.RLock()
	cfg := s.schedule
	cveSvc := s.cveService
	s.mu.RUnlock()

	// 1. Synchro CERT-FR automatique si aucune synchro depuis > 6h
	if cveSvc != nil {
		lastSync := cveSvc.GetLastSyncReport()
		needSync := lastSync == nil
		if lastSync != nil {
			if t, err := time.Parse(time.RFC3339, lastSync.SyncedAt); err == nil && time.Since(t) > 6*time.Hour {
				needSync = true
			}
		}
		if needSync {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			if rep, err := cveSvc.SyncCertFr(ctx, "fr"); err == nil && rep != nil {
				log.Printf("🔄 [Aegis Continuous Posture] Synchro CERT-FR auto : %d bulletins (%d nouveaux).", rep.AlertsParsed, rep.NewIngested)
			}
			cancel()
		}
	}

	if !cfg.Enabled || s.db == nil {
		return
	}

	interval := time.Duration(cfg.IntervalHours) * time.Hour
	if interval < time.Hour {
		interval = 6 * time.Hour
	}

	// 2. Collecte de tous les domaines surveillés associés aux serveurs
	rows, err := s.db.Query(fmt.Sprintf(`
		SELECT COALESCE(monitored_domains::text, '[]') AS monitored_domains
		FROM infrastructure_nodes
		WHERE tenant_id = %s;`, database.QuoteLiteral(defaultTenantID)))
	if err != nil {
		return
	}

	domainSet := make(map[string]bool)
	for _, r := range rows {
		var doms []string
		if raw := strings.TrimSpace(r.String("monitored_domains")); raw != "" && raw != "[]" {
			_ = json.Unmarshal([]byte(raw), &doms)
		}
		for _, d := range doms {
			clean := sanitizeMonitoredDomain(d)
			if clean != "" {
				domainSet[clean] = true
			}
		}
	}

	for dom := range domainSet {
		latest, _ := s.GetLatest(dom)
		needScan := latest == nil || latest.Domain == ""
		if !needScan && latest.ScannedAt != "" {
			if t, err := time.Parse(time.RFC3339, latest.ScannedAt); err == nil && time.Since(t) >= interval {
				needScan = true
			}
		}
		if needScan {
			log.Printf("🔍 [Aegis Continuous Posture] Rafraîchissement automatique du diagnostic pour %s", dom)
			s.RunScan(dom)
		}
	}
}

// UpdateServerDomains associe une liste de domaines surveillés à un serveur et déclenche optionnellement leur audit.
func (s *AuditService) UpdateServerDomains(nodeID string, rawDomains []string, scanNow bool) ([]string, error) {
	if s.db == nil {
		return nil, fmt.Errorf("base de données non initialisée")
	}
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" {
		return nil, fmt.Errorf("node_id requis")
	}

	seen := make(map[string]bool)
	cleaned := make([]string, 0, len(rawDomains))
	for _, d := range rawDomains {
		c := sanitizeMonitoredDomain(d)
		if c != "" && !seen[c] {
			seen[c] = true
			cleaned = append(cleaned, c)
		}
	}

	domJSON, _ := json.Marshal(cleaned)
	if err := s.db.Exec(fmt.Sprintf(`
		UPDATE infrastructure_nodes
		SET monitored_domains = %s::jsonb,
		    updated_at = CURRENT_TIMESTAMP
		WHERE id = %s OR hostname = %s;`,
		database.QuoteLiteral(string(domJSON)),
		database.QuoteLiteral(nodeID),
		database.QuoteLiteral(nodeID),
	)); err != nil {
		return nil, err
	}

	if scanNow {
		for _, dom := range cleaned {
			s.RunScan(dom)
		}
	}

	return cleaned, nil
}

// GetServersPosture retourne la posture sécurité et les mises à jour recommandées en direct pour chaque serveur.
func (s *AuditService) GetServersPosture(tenantID, lang string) ([]ServerPostureReport, error) {
	if tenantID == "" {
		tenantID = s.defaultTenantID
	}

	s.mu.RLock()
	cveSvc := s.cveService
	s.mu.RUnlock()

	var catalog []domain.CVEWarning
	if cveSvc != nil {
		catalog = cveSvc.GetFeed(lang)
	}

	reports := make([]ServerPostureReport, 0)
	if s.db == nil {
		return reports, nil
	}

	rows, err := s.db.Query(fmt.Sprintf(`
		SELECT DISTINCT ON (n.hostname)
			n.id,
			n.hostname,
			host(n.ip_address) AS ip,
			n.provider,
			n.os_info,
			n.status,
			n.updated_at,
			COALESCE(n.host_inventory::text, '{}') AS host_inventory,
			COALESCE(n.latest_processes::text, '[]') AS latest_processes,
			COALESCE(n.monitored_domains::text, '[]') AS monitored_domains
		FROM infrastructure_nodes n
		WHERE n.tenant_id = %s
		ORDER BY n.hostname, n.updated_at DESC;`, database.QuoteLiteral(tenantID)))
	if err != nil {
		return nil, err
	}

	for _, r := range rows {
		hostname := strings.TrimSpace(r.String("hostname"))
		if isHexContainerID(hostname) || hostname == "test-host" || hostname == "test-node" {
			continue
		}

		var inv domain.HostInventory
		if rawInv := strings.TrimSpace(r.String("host_inventory")); rawInv != "" && rawInv != "{}" {
			_ = json.Unmarshal([]byte(rawInv), &inv)
		}

		var procs []domain.ProcessTelemetry
		if rawProcs := strings.TrimSpace(r.String("latest_processes")); rawProcs != "" && rawProcs != "[]" {
			_ = json.Unmarshal([]byte(rawProcs), &procs)
		}

		var monDomains []string
		if rawDoms := strings.TrimSpace(r.String("monitored_domains")); rawDoms != "" && rawDoms != "[]" {
			_ = json.Unmarshal([]byte(rawDoms), &monDomains)
		}

		// Fusion inventaire agent + inférence depuis les processus actifs (pour les serveurs sur ancien agent)
		components := mergeComponents(inv.Components, inferComponentsFromProcesses(procs))
		kernelVersion := strings.TrimSpace(inv.KernelVersion)
		osInfo := strings.TrimSpace(r.String("os_info"))
		if kernelVersion == "" && strings.Contains(osInfo, "Linux ") {
			kernelVersion = osInfo
		}

		updates := correlateComponentsWithCVEs(components, osInfo, catalog)
		criticalCount := 0
		highCount := 0
		unmitigatedCritical := 0
		for _, u := range updates {
			switch strings.ToUpper(u.Severity) {
			case "CRITICAL":
				criticalCount++
				if !u.BlockedByAegis {
					unmitigatedCritical++
				}
			case "HIGH":
				highCount++
			}
		}

		domainsPosture := make([]ServerDomainPosture, 0, len(monDomains))
		lowestDomainScore := 100
		for _, dom := range monDomains {
			latest, _ := s.GetLatest(dom)
			if latest != nil && latest.Domain != "" {
				domainsPosture = append(domainsPosture, ServerDomainPosture{
					Domain:        latest.Domain,
					SecurityScore: latest.SecurityScore,
					SecurityGrade: latest.SecurityGrade,
					EcoScore:      latest.OverallEcoScore,
					EcoGrade:      latest.OverallEcoGrade,
					PQCReady:      latest.PostQuantum.PostQuantumReady,
					CVECount:      len(latest.CVEWarnings),
					ScannedAt:     latest.ScannedAt,
				})
				if latest.SecurityScore < lowestDomainScore {
					lowestDomainScore = latest.SecurityScore
				}
			} else {
				domainsPosture = append(domainsPosture, ServerDomainPosture{
					Domain:        dom,
					SecurityScore: 0,
					SecurityGrade: "—",
					EcoGrade:      "—",
				})
			}
		}

		// Calcul du score de santé global du serveur (0..100)
		healthScore := 100
		healthScore -= unmitigatedCritical * 18
		healthScore -= (criticalCount - unmitigatedCritical) * 6
		healthScore -= highCount * 5
		if len(domainsPosture) > 0 && lowestDomainScore > 0 && lowestDomainScore < healthScore {
			healthScore = (healthScore + lowestDomainScore) / 2
		}
		if healthScore < 15 {
			healthScore = 15
		}

		postureStatus := "UP_TO_DATE"
		if unmitigatedCritical > 0 || healthScore < 65 {
			postureStatus = "ACTION_REQUIRED"
		} else if len(updates) > 0 || healthScore < 85 {
			postureStatus = "UPDATES_RECOMMENDED"
		}

		provider := strings.TrimSpace(r.String("provider"))
		if provider == "" || provider == "ovhcloud" {
			provider = "OVHcloud / KVM VPS"
		}

		reports = append(reports, ServerPostureReport{
			NodeID:           r.String("id"),
			Hostname:         hostname,
			IP:               r.String("ip"),
			Provider:         provider,
			OSInfo:           osInfo,
			KernelVersion:    kernelVersion,
			Status:           r.String("status"),
			HealthScore:      healthScore,
			PostureStatus:    postureStatus,
			Components:       components,
			UpdatesRequired:  updates,
			CriticalUpdates:  criticalCount,
			HighUpdates:      highCount,
			MonitoredDomains: monDomains,
			DomainsPosture:   domainsPosture,
			LastSeenAt:       r.String("updated_at"),
		})
	}

	return reports, nil
}

func sanitizeMonitoredDomain(raw string) string {
	d := strings.TrimSpace(strings.ToLower(raw))
	d = strings.TrimPrefix(d, "https://")
	d = strings.TrimPrefix(d, "http://")
	if idx := strings.IndexByte(d, '/'); idx != -1 {
		d = d[:idx]
	}
	return strings.TrimSpace(d)
}

func inferComponentsFromProcesses(procs []domain.ProcessTelemetry) []domain.DetectedComponent {
	matchers := []struct {
		patterns []string
		name     string
		category string
	}{
		{[]string{"keycloak", "kc.sh", "quarkus-run.jar"}, "Keycloak", "iam"},
		{[]string{"postgres", "timescaledb"}, "PostgreSQL", "database"},
		{[]string{"redis-server", "valkey"}, "Redis", "database"},
		{[]string{"mongod", "mongodb"}, "MongoDB", "database"},
		{[]string{"traefik"}, "Traefik", "proxy"},
		{[]string{"nginx"}, "Nginx", "proxy"},
		{[]string{"caddy"}, "Caddy", "proxy"},
		{[]string{"apache2", "httpd"}, "Apache HTTP Server", "proxy"},
		{[]string{"php-fpm", "php-cgi"}, "PHP", "runtime"},
		{[]string{"node", "nodejs"}, "Node.js", "runtime"},
		{[]string{"dockerd", "containerd"}, "Docker", "container"},
		{[]string{"sshd"}, "OpenSSH", "system"},
		{[]string{"gitlab"}, "GitLab", "devops"},
		{[]string{"drupal"}, "Drupal", "cms"},
		{[]string{"smbd", "samba"}, "Samba", "system"},
	}

	seen := make(map[string]bool)
	out := make([]domain.DetectedComponent, 0)
	for _, p := range procs {
		hay := strings.ToLower(p.Name + " " + p.Cmdline + " " + p.Service)
		for _, m := range matchers {
			if seen[m.name] {
				continue
			}
			for _, pat := range m.patterns {
				if strings.Contains(hay, pat) {
					seen[m.name] = true
					out = append(out, domain.DetectedComponent{
						Name:     m.name,
						Category: m.category,
						Version:  "actif",
						Source:   "process",
					})
					break
				}
			}
		}
	}
	return out
}

func mergeComponents(primary, secondary []domain.DetectedComponent) []domain.DetectedComponent {
	seen := make(map[string]bool, len(primary)+len(secondary))
	out := make([]domain.DetectedComponent, 0, len(primary)+len(secondary))
	for _, c := range primary {
		k := strings.ToLower(strings.TrimSpace(c.Name))
		if k == "" || seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, c)
	}
	for _, c := range secondary {
		k := strings.ToLower(strings.TrimSpace(c.Name))
		if k == "" || seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Name < out[j].Name
	})
	return out
}

// correlateComponentsWithCVEs croise les composants détectés sur un serveur avec le catalogue CVE CERT-FR.
func correlateComponentsWithCVEs(components []domain.DetectedComponent, osInfo string, catalog []domain.CVEWarning) []ServerUpdateItem {
	if len(components) == 0 || len(catalog) == 0 {
		return []ServerUpdateItem{}
	}

	lowerOS := strings.ToLower(osInfo)
	distroMarkers := []string{"ubuntu", "debian", "red hat", "rhel", "suse", "centos", "rocky", "alma"}

	// Mots-clés de correspondance précis par composant détecté
	keywordMap := map[string][]string{
		"keycloak":           {"keycloak"},
		"postgresql":         {"postgresql", "postgres"},
		"redis":              {"redis"},
		"mongodb":            {"mongodb"},
		"traefik":            {"traefik"},
		"nginx":              {"nginx"},
		"caddy":              {"caddy"},
		"apache http server": {"apache http", "httpd"},
		"php":                {"php ", "php-", "php(", "php2shell", "dans php"},
		"node.js":            {"node.js", "nodejs"},
		"docker":             {"docker", "containerd", "runc"},
		"openssh":            {"openssh"},
		"gitlab":             {"gitlab"},
		"drupal":             {"drupal"},
		"samba":              {"samba"},
		"linux kernel":       {"noyau linux", "kernel", "dirtywrap"},
	}

	seenCVE := make(map[string]bool)
	updates := make([]ServerUpdateItem, 0)

	for _, comp := range components {
		compKey := strings.ToLower(strings.TrimSpace(comp.Name))
		keywords, ok := keywordMap[compKey]
		if !ok {
			keywords = []string{compKey}
		}

		for _, cve := range catalog {
			if seenCVE[cve.ID] {
				continue
			}
			hay := strings.ToLower(cve.Component + " " + cve.Title + " " + cve.Name + " " + cve.AffectedVersions)
			matched := false
			for _, kw := range keywords {
				if strings.Contains(hay, kw) {
					matched = true
					break
				}
			}
			if !matched {
				continue
			}

			// Pour les avis noyau Linux spécifiques à une distribution (ex: Red Hat, SUSE, Ubuntu, Debian),
			// ne pas remonter les faux positifs d'une autre distribution si l'OS du serveur est connu.
			if compKey == "linux kernel" && lowerOS != "" {
				lowerTitle := strings.ToLower(cve.Title)
				distroMismatch := false
				for _, dm := range distroMarkers {
					if strings.Contains(lowerTitle, dm) && !strings.Contains(lowerOS, dm) {
						distroMismatch = true
						break
					}
				}
				if distroMismatch {
					continue
				}
			}

			seenCVE[cve.ID] = true
			advURL := urlExtractRegex.FindString(cve.Vector + " " + cve.Remediation)

			updates = append(updates, ServerUpdateItem{
				CVEID:            cve.ID,
				Component:        comp.Name,
				DetectedVersion:  comp.Version,
				Severity:         cve.Severity,
				CVSS:             cve.CVSS,
				Title:            cve.Title,
				AffectedVersions: cve.AffectedVersions,
				Remediation:      cve.Remediation,
				CoverageStatus:   cve.CoverageStatus,
				BlockedByAegis:   cve.BlockedByAegis,
				AdvisoryURL:      advURL,
				PublishedAt:      cve.PublishedAt,
			})
		}
	}

	severityRank := func(sev string) int {
		switch strings.ToUpper(sev) {
		case "CRITICAL":
			return 0
		case "HIGH":
			return 1
		case "MEDIUM":
			return 2
		default:
			return 3
		}
	}

	sort.Slice(updates, func(i, j int) bool {
		ri, rj := severityRank(updates[i].Severity), severityRank(updates[j].Severity)
		if ri != rj {
			return ri < rj
		}
		return updates[i].PublishedAt > updates[j].PublishedAt
	})

	return updates
}
