package service

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/aivo-labs/aegis/backend/internal/database"
)

func (s *DashboardService) GetLiveStreams() (map[string]any, error) {
	return s.GetLiveStreamsFiltered("", "", 50)
}

func (s *DashboardService) GetLiveStreamsFiltered(dateFilter, hostFilter string, limit int) (map[string]any, error) {
	if limit <= 0 || limit > 500 {
		limit = 50
	}

	cacheKey := fmt.Sprintf("%s:%s:%d", dateFilter, hostFilter, limit)
	s.cacheMu.RLock()
	if s.liveStreamsCache != nil && s.liveStreamsCacheKey == cacheKey && time.Since(s.liveStreamsTime) < 3*time.Second {
		cached := s.liveStreamsCache
		s.cacheMu.RUnlock()
		return cached, nil
	}
	s.cacheMu.RUnlock()

	if s.db == nil {
		return map[string]any{
			"status":              "success",
			"ingress_stream":      []any{},
			"egress_stream":       []any{},
			"total_ingress_24h":   0,
			"blocked_ingress_24h": 0,
			"total_egress_24h":    0,
			"blocked_egress_24h":  0,
			"timestamp":           time.Now().UTC().Format(time.RFC3339),
		}, nil
	}

	whereClauseIn := fmt.Sprintf("WHERE tenant_id = %s", database.QuoteLiteral(s.defaultTenantID))
	whereClauseEg := fmt.Sprintf("WHERE tenant_id = %s", database.QuoteLiteral(s.defaultTenantID))

	if dateFilter != "" {
		if _, err := time.Parse("2006-01-02", dateFilter); err == nil {
			whereClauseIn += fmt.Sprintf(" AND timestamp::date = '%s'::date", dateFilter)
			whereClauseEg += fmt.Sprintf(" AND timestamp::date = '%s'::date", dateFilter)
		}
	}

	if hostFilter != "" {
		quotedHost := database.QuoteLiteral("%" + strings.ToLower(hostFilter) + "%")
		whereClauseIn += fmt.Sprintf(" AND (LOWER(COALESCE(metadata->>'host', '')) LIKE %s OR LOWER(request_uri) LIKE %s)", quotedHost, quotedHost)
		whereClauseEg += fmt.Sprintf(" AND LOWER(fqdn) LIKE %s", quotedHost)
	}

	// 1. Ingress stream
	inQuery := fmt.Sprintf(`
		SELECT id, timestamp, host(client_ip) AS client_ip, user_agent, http_method, request_uri,
		       decision, http_status_returned, latency_ms, metadata
		FROM security_audit_logs
		%s
		ORDER BY timestamp DESC
		LIMIT %d;`, whereClauseIn, limit)

	inRows, _ := s.db.Query(inQuery)
	ingressStream := make([]map[string]any, 0, len(inRows))
	for _, row := range inRows {
		var meta map[string]any
		_ = json.Unmarshal([]byte(row.String("metadata")), &meta)
		if meta == nil {
			meta = make(map[string]any)
		}
		dec := row.String("decision")
		status := row.Int("http_status_returned")
		uri := row.String("request_uri")
		threatType := asString(meta, "threat_type", "WAF_INSPECTION")
		cat, scanProb := ClassifyIngressEvent(uri, row.String("http_method"), dec, threatType, status)

		ip := row.String("client_ip")
		lat, lon := IPToGeoCoordinates(ip)

		host := asString(meta, "host", "")
		if host == "" {
			host = asString(meta, "domain", "aegis.aivo.fr")
		}

		ingressStream = append(ingressStream, map[string]any{
			"id":                "in-" + row.String("id"),
			"direction":         "INGRESS",
			"timestamp":         row.String("timestamp"),
			"client_ip":         ip,
			"http_method":       row.String("http_method"),
			"method":            row.String("http_method"),
			"request_uri":       uri,
			"target":            uri,
			"host":              host,
			"domain":            host,
			"user_agent":        row.String("user_agent"),
			"decision":          dec,
			"http_status":       status,
			"status_code":       status,
			"latency_ms":        row.Float("latency_ms"),
			"threat_type":       threatType,
			"threat_category":   cat,
			"category":          cat,
			"scan_probability":  scanProb,
			"hack_probability":  scanProb,
			"severity":          asString(meta, "severity", "LOW"),
			"entropy":           asFloat(meta, "entropy", 2.5),
			"lat":               lat,
			"lon":               lon,
			"metadata":          meta,
		})
	}

	// 2. Egress stream
	egQuery := fmt.Sprintf(`
		SELECT id, timestamp, host(client_ip) AS client_ip, fqdn, domain_entropy,
		       action, threat_type, confidence, latency_ms, metadata
		FROM egress_security_logs
		%s
		ORDER BY timestamp DESC
		LIMIT %d;`, whereClauseEg, limit)

	egRows, _ := s.db.Query(egQuery)
	egressStream := make([]map[string]any, 0, len(egRows))
	for _, row := range egRows {
		var meta map[string]any
		_ = json.Unmarshal([]byte(row.String("metadata")), &meta)
		if meta == nil {
			meta = make(map[string]any)
		}
		action := row.String("action")
		threatType := row.String("threat_type")
		entropy := row.Float("domain_entropy")
		confPct := int(row.Float("confidence") * 100)
		if action == "ALLOW" {
			confPct = 3
		}
		ip := row.String("client_ip")
		lat, lon := IPToGeoCoordinates(ip)

		egressStream = append(egressStream, map[string]any{
			"id":                "eg-" + row.String("id"),
			"direction":         "EGRESS",
			"timestamp":         row.String("timestamp"),
			"client_ip":         ip,
			"target":            row.String("fqdn"),
			"domain":            row.String("fqdn"),
			"target_ip":         row.String("fqdn"),
			"host":              row.String("fqdn"),
			"decision":          action,
			"threat_type":       threatType,
			"exfil_probability": confPct,
			"entropy":           entropy,
			"latency_ms":        row.Float("latency_ms"),
			"lat":               lat,
			"lon":               lon,
			"metadata":          meta,
		})
	}

	// 3. Stats 24h
	totalIn24hRow, _ := s.db.QueryRow(fmt.Sprintf(`
		SELECT COUNT(*) AS total_24h,
		       COUNT(*) FILTER (WHERE decision = 'BLOCK') AS blocked_24h
		FROM security_audit_logs
		WHERE tenant_id = %s AND timestamp >= NOW() - INTERVAL '24 hours';`, database.QuoteLiteral(s.defaultTenantID)))
	totalIn24h := totalIn24hRow.Int("total_24h")
	blockedIn24h := totalIn24hRow.Int("blocked_24h")

	totalEg24hRow, _ := s.db.QueryRow(fmt.Sprintf(`
		SELECT COUNT(*) AS total_24h,
		       COUNT(*) FILTER (WHERE action IN ('BLOCK', 'QUARANTINE')) AS blocked_24h
		FROM egress_security_logs
		WHERE tenant_id = %s AND timestamp >= NOW() - INTERVAL '24 hours';`, database.QuoteLiteral(s.defaultTenantID)))
	totalEg24h := totalEg24hRow.Int("total_24h")
	blockedEg24h := totalEg24hRow.Int("blocked_24h")

	res := map[string]any{
		"status":              "success",
		"ingress_stream":      ingressStream,
		"egress_stream":       egressStream,
		"total_ingress_24h":   totalIn24h,
		"blocked_ingress_24h": blockedIn24h,
		"total_egress_24h":    totalEg24h,
		"blocked_egress_24h":  blockedEg24h,
		"timestamp":           time.Now().UTC().Format(time.RFC3339),
	}

	s.cacheMu.Lock()
	s.liveStreamsCache = res
	s.liveStreamsCacheKey = cacheKey
	s.liveStreamsTime = time.Now()
	s.cacheMu.Unlock()

	return res, nil
}

func (s *DashboardService) SimulatePentestProbes(customHost string) (map[string]any, error) {
	if s.db == nil {
		return map[string]any{"status": "success", "simulated_ingress_count": 6, "simulated_egress_count": 4}, nil
	}
	host := customHost
	if host == "" {
		host = "aegis.aivo.fr"
	}

	protectionEnabled := s.protectionService.IsProtectionEnabled()
	decision := "BLOCK"
	statusCode := 403
	if !protectionEnabled {
		decision = "BYPASS"
		statusCode = 200
	}

	probes := []struct {
		URI      string
		Method   string
		Threat   string
		Severity string
		Entropy  float64
		UA       string
	}{
		{"/wp-login.php", "POST", "SONDE BOTNET CMS / PHP", "HIGH", 3.45, "Mozilla/5.0 sqlmap/1.5.11"},
		{"/wp-content/plugins/revslider/temp/update_extract/revslider/db.php", "GET", "EXPLOIT REVSLIDER RCE", "CRITICAL", 4.12, "nikto/2.1.6"},
		{"/xmlrpc.php", "POST", "XML-RPC AMPLIFICATION & BRUTEFORCE", "HIGH", 3.88, "python-requests/2.31.0"},
		{"/.env", "GET", "EXTRACTION SECRETS (.ENV)", "CRITICAL", 2.91, "gobuster/3.5"},
		{"/phpmyadmin/index.php", "GET", "SONDE PHPMYADMIN EXP", "MEDIUM", 3.10, "zgrab/0.x"},
		{"/api/v1/search?q=1+UNION+SELECT+username,password+FROM+users--", "GET", "INJECTION SQL (UNION SELECT)", "CRITICAL", 4.75, "sqlmap"},
	}

	simulatedIP := "198.51.100.77"
	for _, p := range probes {
		meta := map[string]any{
			"simulated":   true,
			"threat_type": p.Threat,
			"severity":    p.Severity,
			"entropy":     p.Entropy,
			"host":        host,
			"domain":      host,
			"engine":      "Aegis Gate PEP (:8000)",
		}
		metaJSON, _ := json.Marshal(meta)
		insertSQL := fmt.Sprintf(`
			INSERT INTO security_audit_logs (
				tenant_id, client_ip, user_agent, http_method, request_uri, decision, http_status_returned, latency_ms, metadata, timestamp
			) VALUES (
				%s, %s, %s, %s, %s, %s, %d, 0.45, %s::jsonb, CURRENT_TIMESTAMP
			);`,
			database.QuoteLiteral(s.defaultTenantID),
			database.QuoteLiteral(simulatedIP),
			database.QuoteLiteral(p.UA),
			database.QuoteLiteral(p.Method),
			database.QuoteLiteral(p.URI),
			database.QuoteLiteral(decision),
			statusCode,
			database.QuoteLiteral(string(metaJSON)),
		)
		_ = s.db.Exec(insertSQL)
	}

	egressProbes := []struct {
		FQDN       string
		Threat     string
		Entropy    float64
		Confidence float64
		IsMal      bool
	}{
		{"c2-beacon.random-domain.top", "KNOWN_C2_INFRASTRUCTURE", 4.85, 0.98, true},
		{"revshell.xmrig-pool.xyz", "REVERSE_SHELL_C2", 4.62, 0.95, true},
		{"data-tunnel.exfil-dns-payload.io", "DNS_TUNNEL_EXFIL", 4.92, 0.99, true},
		{"api.github.com", "CLEAN_EGRESS", 2.15, 0.05, false},
	}

	for _, eg := range egressProbes {
		egAction := "ALLOW"
		if eg.IsMal {
			if protectionEnabled {
				egAction = "BLOCK"
			} else {
				egAction = "BYPASS"
			}
		}
		egMeta := map[string]any{
			"simulated": true,
			"host":      host,
			"engine":    "Aegis System One DNS Sinkhole (:5053)",
		}
		if egAction == "BLOCK" {
			egMeta["sinkhole_ip"] = "0.0.0.0"
		}
		egMetaJSON, _ := json.Marshal(egMeta)
		insertEgSQL := fmt.Sprintf(`
			INSERT INTO egress_security_logs (
				tenant_id, client_ip, fqdn, domain_entropy, action, threat_type, confidence, latency_ms, metadata, timestamp
			) VALUES (
				%s, %s, %s, %f, %s, %s, %f, 0.85, %s::jsonb, CURRENT_TIMESTAMP
			);`,
			database.QuoteLiteral(s.defaultTenantID),
			database.QuoteLiteral(simulatedIP),
			database.QuoteLiteral(eg.FQDN),
			eg.Entropy,
			database.QuoteLiteral(egAction),
			database.QuoteLiteral(eg.Threat),
			eg.Confidence,
			database.QuoteLiteral(string(egMetaJSON)),
		)
		_ = s.db.Exec(insertEgSQL)
	}

	return map[string]any{
		"status":                  "success",
		"simulated_ingress_count": len(probes),
		"simulated_egress_count":  len(egressProbes),
		"protection_enabled":      protectionEnabled,
	}, nil
}

func (s *DashboardService) GetThreatsFeed(includeCompliant bool) ([]map[string]any, error) {
	key := strconv.FormatBool(includeCompliant)
	s.cacheMu.RLock()
	if s.threatsFeedCache != nil && s.threatsFeedKey == key && time.Since(s.threatsFeedTime) < 3*time.Second {
		cached := s.threatsFeedCache
		s.cacheMu.RUnlock()
		return cached, nil
	}
	s.cacheMu.RUnlock()

	events := make([]map[string]any, 0)
	if s.db == nil {
		return events, nil
	}

	whereClause := "AND decision IN ('BLOCK', 'BYPASS')"
	if includeCompliant {
		whereClause = ""
	}

	inRows, _ := s.db.Query(fmt.Sprintf(`
		SELECT id, timestamp, host(client_ip) AS client_ip, http_method, request_uri,
		       decision, http_status_returned, latency_ms, metadata
		FROM security_audit_logs
		WHERE tenant_id = %s %s
		ORDER BY timestamp DESC LIMIT 35;`, database.QuoteLiteral(s.defaultTenantID), whereClause))

	for _, row := range inRows {
		var meta map[string]any
		_ = json.Unmarshal([]byte(row.String("metadata")), &meta)
		dec := row.String("decision")
		status := row.Int("http_status_returned")
		actionLabel := fmt.Sprintf("BLOCK (%d)", status)
		severity := asString(meta, "severity", "CRITICAL")
		if dec == "BYPASS" {
			actionLabel = fmt.Sprintf("COMPROMIS (%d)", status)
			severity = "CRITICAL"
		} else if dec == "ALLOW" {
			actionLabel = "ALLOW (200)"
			severity = "COMPLIANT"
		}
		ip := row.String("client_ip")
		lat, lon := IPToGeoCoordinates(ip)
		entropyVal := asFloat(meta, "entropy", 4.1)
		targetURI := row.String("http_method") + " " + row.String("request_uri")

		events = append(events, map[string]any{
			"id":             "in-" + row.String("id"),
			"direction":      "ingress",
			"timestamp":      row.String("timestamp"),
			"client_ip":      ip,
			"target":         targetURI,
			"fqdn":           targetURI,
			"entropy":        entropyVal,
			"domain_entropy": entropyVal,
			"action":         actionLabel,
			"decision":       dec,
			"raw_decision":   dec,
			"http_status":    status,
			"severity":       severity,
			"threat_type":    asString(meta, "threat_type", "WAF_INTERCEPTION"),
			"latency_ms":     row.Float("latency_ms"),
			"lat":            lat,
			"lon":            lon,
			"geo": map[string]any{
				"city":         "Paris",
				"country_code": "FR",
				"country":      "France",
			},
			"metadata": map[string]any{"engine": "AEGIS_GATE_PEP"},
		})
	}

	egRows, _ := s.db.Query(fmt.Sprintf(`
		SELECT id, timestamp, host(client_ip) AS client_ip, fqdn, domain_entropy,
		       action, threat_type, latency_ms
		FROM egress_security_logs
		WHERE tenant_id = %s AND action IN ('BLOCK', 'QUARANTINE', 'BYPASS')
		ORDER BY timestamp DESC LIMIT 25;`, database.QuoteLiteral(s.defaultTenantID)))

	for _, row := range egRows {
		act := row.String("action")
		actionLabel := act
		severity := "CRITICAL"
		if act == "BYPASS" {
			actionLabel = "EXFILTRÉ (DNS)"
			severity = "CRITICAL"
		} else if act == "QUARANTINE" {
			severity = "HIGH"
		}
		ip := row.String("client_ip")
		lat, lon := IPToGeoCoordinates(ip)
		fqdn := row.String("fqdn")
		entropyVal := row.Float("domain_entropy")

		events = append(events, map[string]any{
			"id":             "eg-" + row.String("id"),
			"direction":      "egress",
			"timestamp":      row.String("timestamp"),
			"client_ip":      ip,
			"target":         fqdn,
			"fqdn":           "DNS " + fqdn,
			"entropy":        entropyVal,
			"domain_entropy": entropyVal,
			"action":         actionLabel,
			"decision":       act,
			"raw_decision":   act,
			"severity":       severity,
			"threat_type":    row.String("threat_type"),
			"latency_ms":     row.Float("latency_ms"),
			"lat":            lat,
			"lon":            lon,
			"geo": map[string]any{
				"city":         "Paris",
				"country_code": "FR",
				"country":      "France",
			},
			"metadata": map[string]any{"engine": "SYSTEMONE_EGRESS"},
		})
	}

	s.cacheMu.Lock()
	s.threatsFeedCache = events
	s.threatsFeedKey = key
	s.threatsFeedTime = time.Now()
	s.cacheMu.Unlock()

	return events, nil
}

