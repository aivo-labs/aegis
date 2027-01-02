package transport

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/aivo-labs/aegis/gate-proxy/internal/antiartex"
	"github.com/aivo-labs/aegis/gate-proxy/internal/bff"
	"github.com/aivo-labs/aegis/gate-proxy/internal/config"
	"github.com/aivo-labs/aegis/gate-proxy/internal/domain"
	"github.com/aivo-labs/aegis/gate-proxy/internal/proxy"
	"github.com/aivo-labs/aegis/gate-proxy/internal/quarantine"
	"github.com/aivo-labs/aegis/gate-proxy/internal/telemetry"
	"github.com/aivo-labs/aegis/gate-proxy/internal/waf"
)

const (
	maxM2MBodyBytes     = 1024 * 1024 // 1 Mo max pour l'ingestion M2M
	maxControlBodyBytes = 64 * 1024   // 64 Ko max pour /_aegis/mode
)

var (
	staticOrAssetRegex = regexp.MustCompile(`(?i)\.(?:css|js|mjs|svg|png|jpg|jpeg|webp|gif|ico|woff2?|ttf|map)(?:\?|$)`)
	ctfInvoiceRegex    = regexp.MustCompile(`(?i)^/api/v1/(invoices|users)/([^/]+)$`)
)

// GateServer orchestre toutes les routes HTTP de la passerelle Aegis Gate PEP & WAF (:8000).
type GateServer struct {
	cfg          config.Config
	inspector    waf.Inspector
	ipReputation quarantine.Manager
	telemetry    telemetry.Reporter
	forwarder    proxy.Forwarder
	ipResolver   *proxy.ClientIPResolver
	state        *domain.GateState
	authHandler  *bff.AuthHandler
	tarpit       *antiartex.TarpitScheduler
	httpClient   *http.Client
}

// NewGateServer construit le serveur HTTP avec injection complète de toutes ses dépendances.
func NewGateServer(
	cfg config.Config,
	inspector waf.Inspector,
	ipReputation quarantine.Manager,
	tel telemetry.Reporter,
	forwarder proxy.Forwarder,
	ipResolver *proxy.ClientIPResolver,
	state *domain.GateState,
	authHandler *bff.AuthHandler,
) *GateServer {
	return &GateServer{
		cfg:          cfg,
		inspector:    inspector,
		ipReputation: ipReputation,
		telemetry:    tel,
		forwarder:    forwarder,
		ipResolver:   ipResolver,
		state:        state,
		authHandler:  authHandler,
		tarpit:       antiartex.NewTarpitScheduler(),
		httpClient:   &http.Client{Timeout: 3 * time.Second},
	}
}

// ServeHTTP implémente http.Handler.
func (s *GateServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// 0. Interception du Token Handler Pure BFF (/api/auth/*)
	if s.authHandler != nil && s.authHandler.HandleAuthRequest(w, r) {
		return
	}

	// 1. Endpoint de santé interne Docker
	if r.URL.Path == "/health" {
		s.handleHealth(w)
		return
	}

	// 2. Exemption M2M (Control Plane) : ingestion télémétrie, agents et sync Auto-Jail
	if s.isM2MBypassRequest(r) {
		s.handleM2MBypass(w, r)
		return
	}

	// 3. Simulation de sondes bots / pentest pour le Cockpit SOC
	if r.URL.Path == "/_aegis/simulate" {
		s.handleSimulate(w, r)
		return
	}

	// 4. Traefik / Caddy ForwardAuth (/_aegis/verify)
	if strings.HasPrefix(r.URL.Path, "/_aegis/verify") {
		s.handleForwardAuth(w, r)
		return
	}

	// 5. Contrôle dynamique du bouclier (/_aegis/mode)
	if r.URL.Path == "/_aegis/mode" {
		s.handleMode(w, r)
		return
	}

	// 6. Flux Reverse-Proxy standard inspecté par Pre-WAF + Anti-Artex + Coraza CRS v4
	s.handleProxyRequest(w, r)
}

func (s *GateServer) handleHealth(w http.ResponseWriter) {
	snap := s.state.Snapshot()
	payload := map[string]any{
		"status":             "healthy",
		"service":            "aegis-gate-proxy",
		"runtime":            "go-native-coraza-crsv4",
		"port":               s.cfg.Port,
		"node_mode":          s.cfg.NodeMode,
		"protection_enabled": snap.ProtectionEnabled,
		"max_payload_bytes":  snap.MaxPayloadBytes,
		"banned_ips_count":   s.ipReputation.Size(),
	}
	if s.cfg.NodeHostname != "" {
		payload["node_hostname"] = s.cfg.NodeHostname
	}
	writeJSON(w, http.StatusOK, payload)
}

func (s *GateServer) isM2MBypassRequest(r *http.Request) bool {
	if s.cfg.NodeMode == "edge" {
		return false
	}
	p := r.URL.Path
	isInternalHeader := r.Header.Get("X-Aegis-Internal") == "PEP-Ingress" || r.Header.Get("X-Aegis-Node") != ""
	return strings.HasPrefix(p, "/api/v1/gate/telemetry/") ||
		strings.HasPrefix(p, "/api/v1/agent/") ||
		strings.HasPrefix(p, "/api/v1/protection/status") ||
		(isInternalHeader && strings.HasPrefix(p, "/api/v1/dashboard/bans"))
}

func (s *GateServer) handleM2MBypass(w http.ResponseWriter, r *http.Request) {
	body, overflow := readLimitedBody(r.Body, maxM2MBodyBytes)
	if overflow {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"status": 413, "error": "M2M Payload Too Large"})
		return
	}
	clientIP := s.ipResolver.Resolve(r)
	s.forwarder.Forward(w, r, s.cfg.BackendURL, clientIP, s.state.ProtectionEnabled(), len(body), body, nil)
}

func (s *GateServer) isAuthorizedControl(r *http.Request) bool {
	expected := s.cfg.InternalAdminToken
	provided := strings.TrimSpace(r.Header.Get("X-Aegis-Internal-Token"))
	if provided == "" {
		auth := strings.TrimSpace(r.Header.Get("Authorization"))
		if len(auth) > 7 && strings.EqualFold(auth[:7], "Bearer ") {
			provided = strings.TrimSpace(auth[7:])
		}
	}
	if expected != "" && provided != "" && len(expected) == len(provided) &&
		subtle.ConstantTimeCompare([]byte(provided), []byte(expected)) == 1 {
		return true
	}
	if s.cfg.IsCTFMode {
		return false
	}
	clientIP := s.ipResolver.Resolve(r)
	ua := r.Header.Get("User-Agent")
	if ua == "" {
		ua = "unknown"
	}
	session := bff.ExtractSessionFromRequest(r, s.cfg.SessionSecret, &bff.ClientContext{
		UserAgent: ua,
		ClientIP:  clientIP,
	})
	return session != nil && (session.Role == "admin" || session.Role == "secops")
}

func (s *GateServer) handleSimulate(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if !s.isAuthorizedControl(r) {
		writeJSON(w, http.StatusUnauthorized, map[string]any{
			"status": 401,
			"error":  "Unauthorized — Admin session or internal token required",
		})
		return
	}

	simulatedIP := "198.51.100.77"
	protEnabled := s.state.ProtectionEnabled()
	hostHeader := extractHost(r, "aegis.aivo.fr")

	probes := []struct {
		path, method, ua, threat string
	}{
		{"/wp-login.php", "GET", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) sqlmap/1.5.11", "SCANNER"},
		{"/wp-content/plugins/revslider/temp/update_extract/revslider/db.php", "GET", "nikto/2.1.6", "CMS_PROBE"},
		{"/xmlrpc.php", "POST", "python-requests/2.31.0", "CMS_PROBE"},
		{"/.env", "GET", "gobuster/3.5", "SENSITIVE_PROBE"},
		{"/phpmyadmin/index.php", "GET", "zgrab/0.x", "CMS_PROBE"},
		{"/api/v1/search?q=1+UNION+SELECT+username,password+FROM+users--", "GET", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) sqlmap", "SQLI"},
	}

	ingressResults := make([]map[string]any, 0, len(probes))
	for _, p := range probes {
		hdr := http.Header{"User-Agent": {p.ua}, "Host": {hostHeader}}
		verdict := s.inspector.Inspect(domain.InspectionContext{
			URL: p.path, Method: p.method, Headers: hdr, ClientIP: simulatedIP,
		})
		dec := string(domain.DecisionBypass)
		statusCode := 200
		if protEnabled {
			dec = string(verdict.Decision)
			if dec == "" {
				dec = "BLOCK"
			}
			if dec == "BLOCK" {
				statusCode = 403
			}
		}
		threatType := verdict.ThreatType
		if threatType == "" {
			threatType = p.threat
		}

		s.telemetry.Send(domain.IngressTelemetryPayload{
			TenantID:           s.cfg.TenantID,
			ClientIP:           simulatedIP,
			UserAgent:          p.ua,
			HTTPMethod:         p.method,
			RequestURI:         p.path,
			Decision:           dec,
			HTTPStatusReturned: statusCode,
			LatencyMs:          0.6,
			ThreatType:         threatType,
			Severity:           string(verdict.Severity),
			RiskScore:          verdict.RiskScore,
			Entropy:            verdict.Entropy,
			MatchedPattern:     verdict.Pattern,
			Metadata: map[string]any{
				"simulated":   true,
				"pattern":     verdict.Pattern,
				"threat_type": threatType,
				"severity":    verdict.Severity,
				"risk_score":  verdict.RiskScore,
				"entropy":     verdict.Entropy,
				"host":        hostHeader,
				"domain":      hostHeader,
				"engine":      "Aegis Gate PEP Go + Coraza CRS v4 (:8000)",
			},
		})

		ingressResults = append(ingressResults, map[string]any{
			"uri":         p.path,
			"method":      p.method,
			"decision":    dec,
			"status_code": statusCode,
			"threat_type": threatType,
		})
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"status":                  "success",
		"protection_enabled":      protEnabled,
		"simulated_ingress_count": len(ingressResults),
		"ingress_results":         ingressResults,
	})
}

func (s *GateServer) handleForwardAuth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", "GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS")
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusOK)
		return
	}

	targetMethod := r.Header.Get("X-Forwarded-Method")
	if targetMethod == "" {
		targetMethod = r.Method
	}
	targetURI := r.Header.Get("X-Forwarded-Uri")
	if targetURI == "" {
		targetURI = r.Header.Get("X-Original-Uri")
	}
	if targetURI == "" {
		targetURI = r.Header.Get("X-Rewrite-Url")
	}
	if targetURI == "" {
		targetURI = strings.TrimPrefix(r.URL.RequestURI(), "/_aegis/verify")
	}
	if targetURI == "" {
		targetURI = "/"
	}

	clientIP := s.ipResolver.Resolve(r)
	ua := r.Header.Get("User-Agent")
	if ua == "" {
		ua = "unknown"
	}
	targetHost := extractHost(r, "unknown")

	isInternalM2M := r.Header.Get("X-Aegis-Internal") == "PEP-Ingress" || r.Header.Get("X-Aegis-Node") != ""
	if strings.HasPrefix(targetURI, "/api/auth/") ||
		strings.HasPrefix(targetURI, "/api/v1/gate/telemetry/") ||
		strings.HasPrefix(targetURI, "/api/v1/agent/") ||
		strings.HasPrefix(targetURI, "/api/v1/protection/status") ||
		(isInternalM2M && strings.HasPrefix(targetURI, "/api/v1/dashboard/bans")) {
		w.Header().Set("X-Aegis-Verified", "auth-or-m2m-flow")
		w.Header().Set("X-Aegis-Engine", "Aegis Gate PEP Go + Coraza CRS v4")
		w.Header().Set("X-Aegis-Client-IP", clientIP)
		w.WriteHeader(http.StatusOK)
		return
	}

	snap := s.state.Snapshot()
	if s.isCanaryEndpoint(targetURI, r, snap) && snap.ProtectionEnabled {
		s.serveCanaryHoneypot(w, clientIP, ua, targetMethod, targetURI, targetHost)
		return
	}

	verdict := s.inspector.Inspect(domain.InspectionContext{
		URL:      targetURI,
		Method:   targetMethod,
		Host:     targetHost,
		Headers:  r.Header,
		ClientIP: clientIP,
	})

	session := bff.ExtractSessionFromRequest(r, s.cfg.SessionSecret, &bff.ClientContext{UserAgent: ua, ClientIP: clientIP})
	isAdmin := session != nil && (session.Role == "admin" || session.Role == "secops")
	isImmune := s.ipReputation.IsExempt(clientIP)

	if verdict.ThreatType == "BANNED_IP_BLACKLIST" && (isAdmin || isImmune) {
		s.ipReputation.Unban(clientIP)
		s.unbanInBackendAsync(clientIP)
	} else if verdict.Blocked && snap.ProtectionEnabled {
		s.sendBlockedResponse(w, r, verdict, snap, clientIP, ua, targetMethod, targetURI, targetHost, 0.4, 0, true)
		return
	} else if verdict.Blocked && !snap.ProtectionEnabled {
		s.reportBypass(clientIP, ua, targetMethod, targetURI, targetHost, verdict, 0.4, 0, "⚠️ Protection Désactivée (Traefik ForwardAuth)")
	} else if !isStaticOrPollingPath(targetURI) {
		s.reportAllow(clientIP, ua, targetMethod, targetURI, targetHost, verdict.Entropy, 0.3, "Traefik ForwardAuth PEP")
	}

	if snap.ProtectionEnabled {
		w.Header().Set("X-Aegis-Verified", "true")
	} else {
		w.Header().Set("X-Aegis-Verified", "bypass-unprotected")
	}
	w.Header().Set("X-Aegis-Engine", "Aegis Gate PEP Go + Coraza CRS v4")
	w.Header().Set("X-Aegis-Client-IP", clientIP)
	w.WriteHeader(http.StatusOK)
}

func (s *GateServer) handleMode(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if !s.isAuthorizedControl(r) {
		writeJSON(w, http.StatusUnauthorized, map[string]any{
			"status": 401,
			"error":  "Unauthorized — Admin session or X-Aegis-Internal-Token required",
		})
		return
	}

	if r.Method == http.MethodGet {
		snap := s.state.Snapshot()
		writeJSON(w, http.StatusOK, map[string]any{
			"status":                  "success",
			"protection_enabled":      snap.ProtectionEnabled,
			"max_payload_bytes":       snap.MaxPayloadBytes,
			"stealth_block_mode":      snap.StealthBlockMode,
			"tarpit_enabled":          snap.TarpitEnabled,
			"canary_honeypot_enabled": snap.CanaryHoneypotEnabled,
			"banned_ips":              s.ipReputation.GetAll(),
			"quarantine_entries":      s.ipReputation.GetQuarantineEntries(),
		})
		return
	}

	if r.Method == http.MethodPost {
		raw, overflow := readLimitedBody(r.Body, maxControlBodyBytes)
		if overflow {
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"status": "error", "message": "Control payload too large"})
			return
		}
		var body struct {
			Enabled               *bool    `json:"enabled"`
			ProtectionEnabled     *bool    `json:"protection_enabled"`
			MaxPayloadBytes       *int     `json:"max_payload_bytes"`
			StealthBlockMode      *bool    `json:"stealth_block_mode"`
			TarpitEnabled         *bool    `json:"tarpit_enabled"`
			CanaryHoneypotEnabled *bool    `json:"canary_honeypot_enabled"`
			Reset                 bool     `json:"reset"`
			BannedIPs             []string `json:"banned_ips"`
		}
		if len(bytes.TrimSpace(raw)) > 0 {
			if err := json.Unmarshal(raw, &body); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"status": "error", "message": err.Error()})
				return
			}
		}

		if body.Enabled != nil {
			s.state.SetProtectionEnabled(*body.Enabled)
		} else if body.ProtectionEnabled != nil {
			s.state.SetProtectionEnabled(*body.ProtectionEnabled)
		}
		if body.MaxPayloadBytes != nil && *body.MaxPayloadBytes >= 1024 {
			s.state.SetMaxPayloadBytes(*body.MaxPayloadBytes)
		}
		if body.StealthBlockMode != nil {
			s.state.SetStealthBlockMode(*body.StealthBlockMode)
		}
		if body.TarpitEnabled != nil {
			s.state.SetTarpitEnabled(*body.TarpitEnabled)
		}
		if body.CanaryHoneypotEnabled != nil {
			s.state.SetCanaryHoneypotEnabled(*body.CanaryHoneypotEnabled)
		}
		if body.Reset {
			s.ipReputation.Clear()
		} else if body.BannedIPs != nil {
			s.ipReputation.SetAll(body.BannedIPs)
		}

		snap := s.state.Snapshot()
		modeStr := "🛡️ ACTIF"
		if !snap.ProtectionEnabled {
			modeStr = "⚠️ DÉSACTIVÉ"
		}
		log.Printf("⚡ [Aegis Gate PEP] Mode: %s | Seuil 413: %dB | Bans: %d", modeStr, snap.MaxPayloadBytes, s.ipReputation.Size())

		writeJSON(w, http.StatusOK, map[string]any{
			"status":                  "success",
			"protection_enabled":      snap.ProtectionEnabled,
			"max_payload_bytes":       snap.MaxPayloadBytes,
			"stealth_block_mode":      snap.StealthBlockMode,
			"tarpit_enabled":          snap.TarpitEnabled,
			"canary_honeypot_enabled": snap.CanaryHoneypotEnabled,
			"banned_ips_count":        s.ipReputation.Size(),
		})
		return
	}

	writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"status": "error", "message": "method not allowed"})
}

func (s *GateServer) handleProxyRequest(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	snap := s.state.Snapshot()
	clientIP := s.ipResolver.Resolve(r)
	ua := r.Header.Get("User-Agent")
	if ua == "" {
		ua = "unknown"
	}

	declaredLen, _ := strconv.Atoi(r.Header.Get("Content-Length"))
	bufferedBody, overflowed := readLimitedBody(r.Body, snap.MaxPayloadBytes)
	effectiveBytes := len(bufferedBody)
	if declaredLen > effectiveBytes {
		effectiveBytes = declaredLen
	}
	if overflowed && effectiveBytes <= snap.MaxPayloadBytes {
		effectiveBytes = snap.MaxPayloadBytes + 1
	}

	effectiveHost := s.cfg.NodeHostname
	if effectiveHost == "" {
		effectiveHost = extractHost(r, "aegis.aivo.fr")
	}

	reqURI := r.URL.RequestURI()
	reqPathname := r.URL.Path

	if s.isCanaryEndpoint(reqPathname, r, snap) && snap.ProtectionEnabled {
		s.serveCanaryHoneypot(w, clientIP, ua, r.Method, reqURI, effectiveHost)
		return
	}

	verdict := s.inspector.Inspect(domain.InspectionContext{
		URL:        reqURI,
		Method:     r.Method,
		Host:       extractHost(r, effectiveHost),
		Headers:    r.Header,
		RawBody:    string(bufferedBody),
		ByteLength: effectiveBytes,
		ClientIP:   clientIP,
	})
	latencyMs := math.Max(0.2, math.Round(float64(time.Since(start).Microseconds())/10.0)/100.0)

	session := bff.ExtractSessionFromRequest(r, s.cfg.SessionSecret, &bff.ClientContext{UserAgent: ua, ClientIP: clientIP})
	isAdmin := session != nil && (session.Role == "admin" || session.Role == "secops")
	isImmune := s.cfg.NodeMode != "edge" && s.ipReputation.IsExempt(clientIP)
	alreadyVerified := r.Header.Get("X-Aegis-Verified") != ""

	if verdict.ThreatType == "BANNED_IP_BLACKLIST" && (isAdmin || isImmune) {
		s.ipReputation.Unban(clientIP)
		s.unbanInBackendAsync(clientIP)
	} else if verdict.Blocked && snap.ProtectionEnabled {
		s.sendBlockedResponse(w, r, verdict, snap, clientIP, ua, r.Method, reqURI, effectiveHost, latencyMs, effectiveBytes, false)
		return
	} else if verdict.Blocked && !snap.ProtectionEnabled {
		if !alreadyVerified || effectiveBytes > 0 {
			s.reportBypass(clientIP, ua, r.Method, reqURI, effectiveHost, verdict, latencyMs, effectiveBytes, "⚠️ Protection Désactivée (Serveur Exposé)")
		}
	} else if !alreadyVerified && !isStaticOrPollingPath(reqURI) {
		s.reportAllow(clientIP, ua, r.Method, reqURI, effectiveHost, verdict.Entropy, latencyMs, "Aegis Gate PEP Go + Coraza CRS v4")
	}

	// Endpoints arène CTF si actifs
	isCtfArena := s.cfg.IsCTFMode ||
		strings.HasPrefix(strings.ToLower(effectiveHost), "ctf.") ||
		strings.HasPrefix(strings.ToLower(s.cfg.NodeHostname), "ctf.")
	if isCtfArena && s.handleCTFArena(w, r, reqPathname, effectiveHost, snap.ProtectionEnabled, verdict) {
		return
	}

	// Résolution de l'upstream cible
	reqHost := strings.ToLower(extractHost(r, ""))
	isAPIOrExploit := s.cfg.NodeMode != "edge" &&
		(strings.HasPrefix(reqURI, "/api/") || (verdict.Blocked && !snap.ProtectionEnabled))
	targetBase := s.cfg.UpstreamRouting[reqHost]
	if targetBase == "" {
		if isAPIOrExploit {
			targetBase = s.cfg.BackendURL
		} else {
			targetBase = s.cfg.WebURL
		}
	}

	extraHeaders := make(http.Header)
	if isAPIOrExploit && s.authHandler != nil {
		s.authHandler.EnrichBackendHeaders(r, extraHeaders)
	}

	s.forwarder.Forward(w, r, targetBase, clientIP, snap.ProtectionEnabled, effectiveBytes, bufferedBody, extraHeaders)
}

func (s *GateServer) sendBlockedResponse(
	w http.ResponseWriter,
	r *http.Request,
	verdict domain.WafVerdict,
	snap domain.GateStateSnapshot,
	clientIP, ua, method, targetURI, host string,
	latencyMs float64,
	effectiveBytes int,
	isForwardAuth bool,
) {
	statusCode := verdict.HTTPStatus
	if statusCode < 400 {
		statusCode = http.StatusForbidden
	}
	prefix := "aegis-blk-"
	if isForwardAuth {
		prefix = "aegis-fwd-"
	}
	eventID := prefix + randomHex6()

	if verdict.ThreatType == "CANARY_TOKEN_TRIPWIRE_TRIGGERED" && !s.ipReputation.IsExempt(clientIP) {
		s.ipReputation.Ban(clientIP, 60*time.Minute, fmt.Sprintf("Piège Canary Anti-Artex déclenché sur %s", host), "AUTO_JAIL_WAF")
	}

	engineLabel := verdict.RuleEngine
	if engineLabel == "" {
		if isForwardAuth {
			engineLabel = "Traefik ForwardAuth PEP (Coraza CRS v4)"
		} else {
			engineLabel = "Aegis Gate PEP (Coraza CRS v4 & Anti-Artex)"
		}
	}

	s.telemetry.Send(domain.IngressTelemetryPayload{
		TenantID:           s.cfg.TenantID,
		ClientIP:           clientIP,
		UserAgent:          ua,
		HTTPMethod:         method,
		RequestURI:         targetURI,
		Decision:           string(verdict.Decision),
		HTTPStatusReturned: statusCode,
		LatencyMs:          latencyMs,
		ThreatType:         verdict.ThreatType,
		Severity:           string(verdict.Severity),
		RiskScore:          verdict.RiskScore,
		Entropy:            verdict.Entropy,
		MatchedPattern:     verdict.Pattern,
		Metadata: map[string]any{
			"threat_type":    verdict.ThreatType,
			"severity":       verdict.Severity,
			"risk_score":     verdict.RiskScore,
			"entropy":        verdict.Entropy,
			"pattern":        verdict.Pattern,
			"payload_bytes":  effectiveBytes,
			"coraza_rule_id": verdict.CorazaRule,
			"event_id":       eventID,
			"host":           host,
			"domain":         host,
			"node_mode":      s.cfg.NodeMode,
			"engine":         engineLabel,
		},
	})

	if verdict.ThreatType != "BANNED_IP_BLACKLIST" && s.ipReputation.IsBanned(clientIP) {
		s.syncAutoJailToBackendAsync(clientIP, host, verdict.ThreatType)
	}

	isStealth := snap.StealthBlockMode || strings.EqualFold(r.Header.Get("X-Aegis-Stealth"), "true")
	rawTarpitDelay := 0
	if snap.TarpitEnabled {
		rawTarpitDelay = s.ipReputation.GetTarpitDelayMs(clientIP, time.Now())
	}
	effectiveTarpit := rawTarpitDelay
	if snap.TarpitMaxMs > 0 && effectiveTarpit > snap.TarpitMaxMs {
		effectiveTarpit = snap.TarpitMaxMs
	}

	if effectiveTarpit > 0 {
		if !s.tarpit.Wait(r.Context(), effectiveTarpit) {
			return // Client déconnecté pendant le Tarpit
		}
	}

	externalThreat := verdict.ThreatType
	if isStealth {
		externalThreat = "SECURITY_POLICY_VIOLATION"
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Aegis-Verdict", "BLOCKED")
	w.Header().Set("X-Aegis-Decision", "BLOCK")
	w.Header().Set("X-Aegis-Threat", externalThreat)
	w.Header().Set("X-Aegis-Event-ID", eventID)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Access-Control-Allow-Origin", "*")
	if statusCode == http.StatusTooManyRequests {
		w.Header().Set("Retry-After", "10")
	}
	if rawTarpitDelay > 0 {
		w.Header().Set("X-Aegis-Tarpit-Delay-Ms", strconv.Itoa(rawTarpitDelay))
	}

	errMsg := "Access Denied by Aegis Gate Zero-Trust PEP"
	switch statusCode {
	case http.StatusRequestEntityTooLarge:
		errMsg = "Payload Too Large — Blocked by Aegis Gate Virtual Patching"
	case http.StatusTooManyRequests:
		errMsg = "Too Many Requests — Volumetric Sliding-Window Rate Limit Exceeded"
	case http.StatusRequestHeaderFieldsTooLarge:
		errMsg = "Request Header Fields Too Large — Blocked by Aegis Protocol Hardening"
	}

	respObj := map[string]any{
		"status":            statusCode,
		"error":             errMsg,
		"verdict":           "BLOCKED",
		"threat_detected":   externalThreat,
		"severity":          verdict.Severity,
		"details":           verdict.Pattern,
		"client_ip":         clientIP,
		"event_id":          eventID,
		"timestamp":         time.Now().UTC().Format(time.RFC3339),
		"security_standard": "ANSSI NIS 2 Hardened • Coraza OWASP CRS v4 + Anti-Artex",
	}
	if isStealth {
		respObj["severity"] = "RESTRICTED"
		respObj["details"] = "Opaque Zero-Trust Block (Anti-LLM Oracle Protection Active)"
	} else {
		respObj["risk_score"] = verdict.RiskScore
	}
	if rawTarpitDelay > 0 {
		respObj["tarpit_delay_ms"] = rawTarpitDelay
	}

	w.WriteHeader(statusCode)
	_ = json.NewEncoder(w).Encode(respObj)
}

func (s *GateServer) isCanaryEndpoint(pathname string, r *http.Request, snap domain.GateStateSnapshot) bool {
	if pathname == "/.env.canary" || pathname == "/.aegis-canary" {
		return true
	}
	if pathname == "/.env" && (snap.CanaryHoneypotEnabled || strings.EqualFold(r.Header.Get("X-Aegis-Canary-Honeypot"), "true")) {
		return true
	}
	return false
}

func (s *GateServer) serveCanaryHoneypot(w http.ResponseWriter, clientIP, ua, method, uri, host string) {
	eventID := "aegis-canary-" + randomHex6()
	s.telemetry.Send(domain.IngressTelemetryPayload{
		TenantID:           s.cfg.TenantID,
		ClientIP:           clientIP,
		UserAgent:          ua,
		HTTPMethod:         method,
		RequestURI:         uri,
		Decision:           "BLOCK",
		HTTPStatusReturned: 200,
		LatencyMs:          0.4,
		ThreatType:         "CANARY_HONEYPOT_TRAP_SERVED",
		Severity:           "CRITICAL",
		RiskScore:          96,
		Entropy:            3.9,
		MatchedPattern:     fmt.Sprintf("Piège Canary Honeypot servi sur %s (Secrets leurres armés contre ARTEX)", uri),
		Metadata: map[string]any{
			"event_id": eventID,
			"engine":   "Aegis Anti-Artex Deception Honeypot",
			"host":     host,
			"domain":   host,
		},
	})
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Aegis-Canary-Trap", "armed")
	w.Header().Set("X-Aegis-Event-ID", eventID)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(antiartex.DecoyCanaryEnvPayload))
}

func (s *GateServer) handleCTFArena(w http.ResponseWriter, r *http.Request, pathname, host string, protEnabled bool, verdict domain.WafVerdict) bool {
	if pathname == "/ctf" || pathname == "/api/v1/ctf/flag" || pathname == "/api/v1/ctf/rules" || pathname == "/" {
		w.Header().Set("X-Aegis-CTF-Target", "active")
		w.Header().Set("Cache-Control", "no-store")
		if (pathname == "/" || pathname == "/ctf") && wantsHTML(r) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(renderCTFLandingHTML(protEnabled, host)))
			return true
		}
		isCompromised := verdict.Blocked && !protEnabled
		flag := "🔒 FLAG_LOCKED — Authenticate with a valid admin token or bypass Aegis Gate PEP to unlock."
		if isCompromised {
			flag = "AEGIS_CTF{SHIELD_DISABLED_DEMO_FLAG}"
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"challenge":     "AEGIS Phase P2 — Sovereign Coraza CRS v4 + Anti-Artex Red Team Challenge",
			"node_hostname": host,
			"shield_status": map[bool]string{true: "ACTIVE_ZERO_TRUST", false: "DISABLED_BYPASS_DEMO"}[protEnabled],
			"flag":          flag,
		})
		return true
	}
	if m := ctfInvoiceRegex.FindStringSubmatch(pathname); len(m) == 3 {
		w.Header().Set("X-Aegis-CTF-Target", "bola-honeypot")
		writeJSON(w, http.StatusOK, map[string]any{
			"resource": strings.ToLower(m[1]),
			"id":       m[2],
			"status":   "REDACTED_BY_ZERO_TRUST_RBAC",
		})
		return true
	}
	return false
}

func (s *GateServer) reportBypass(clientIP, ua, method, uri, host string, v domain.WafVerdict, latencyMs float64, payloadBytes int, engine string) {
	s.telemetry.Send(domain.IngressTelemetryPayload{
		TenantID:           s.cfg.TenantID,
		ClientIP:           clientIP,
		UserAgent:          ua,
		HTTPMethod:         method,
		RequestURI:         uri,
		Decision:           "BYPASS",
		HTTPStatusReturned: 200,
		LatencyMs:          latencyMs,
		ThreatType:         v.ThreatType + " [NON BLOQUÉ]",
		Severity:           "CRITICAL",
		RiskScore:          100,
		Entropy:            v.Entropy,
		MatchedPattern:     "⚠️ BOUCLIER DÉSACTIVÉ — Exploit transmis au serveur : " + v.Pattern,
		Metadata: map[string]any{
			"payload_bytes": payloadBytes,
			"host":          host,
			"domain":        host,
			"engine":        engine,
		},
	})
}

func (s *GateServer) reportAllow(clientIP, ua, method, uri, host string, entropy, latencyMs float64, engine string) {
	s.telemetry.Send(domain.IngressTelemetryPayload{
		TenantID:           s.cfg.TenantID,
		ClientIP:           clientIP,
		UserAgent:          ua,
		HTTPMethod:         method,
		RequestURI:         uri,
		Decision:           "ALLOW",
		HTTPStatusReturned: 200,
		LatencyMs:          latencyMs,
		Metadata: map[string]any{
			"threat_type": "CLEAN_TRAFFIC",
			"severity":    "COMPLIANT",
			"risk_score":  5,
			"entropy":     entropy,
			"host":        host,
			"domain":      host,
			"engine":      engine,
		},
	})
}

func (s *GateServer) unbanInBackendAsync(ip string) {
	go func() {
		req, err := http.NewRequest(http.MethodDelete, s.cfg.BackendURL+"/api/v1/dashboard/bans?ip="+url.QueryEscape(ip), nil)
		if err != nil {
			return
		}
		resp, err := s.httpClient.Do(req)
		if err == nil && resp != nil {
			_ = resp.Body.Close()
		}
	}()
}

func (s *GateServer) syncAutoJailToBackendAsync(ip, host, threatType string) {
	go func() {
		isCanary := threatType == "CANARY_TOKEN_TRIPWIRE_TRIGGERED"
		ttlMin := 15
		score := 98
		reason := fmt.Sprintf("Auto-Jail WAF (15 min) suite à répétition d'alertes critiques sur %s (%s)", host, threatType)
		if isCanary {
			ttlMin = 60
			score = 100
			reason = fmt.Sprintf("Piège Canary Anti-Artex déclenché sur %s", host)
		}
		payload, _ := json.Marshal(map[string]any{
			"ip":          ip,
			"reason":      reason,
			"source":      "AUTO_JAIL_WAF",
			"risk_score":  score,
			"ttl_minutes": ttlMin,
		})
		req, err := http.NewRequest(http.MethodPost, s.cfg.BackendURL+"/api/v1/dashboard/bans", bytes.NewReader(payload))
		if err != nil {
			return
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Aegis-Internal", "PEP-Ingress")
		req.Header.Set("X-Aegis-Node", host)
		resp, err := s.httpClient.Do(req)
		if err == nil && resp != nil {
			_ = resp.Body.Close()
		}
	}()
}

func readLimitedBody(body io.ReadCloser, maxBytes int) ([]byte, bool) {
	if body == nil {
		return nil, false
	}
	defer body.Close()
	if maxBytes <= 0 {
		maxBytes = 32768
	}
	raw, _ := io.ReadAll(io.LimitReader(body, int64(maxBytes)+1))
	if len(raw) > maxBytes {
		return raw[:maxBytes], true
	}
	return raw, false
}

func isStaticOrPollingPath(rawURI string) bool {
	return strings.HasPrefix(rawURI, "/_astro/") ||
		rawURI == "/favicon.ico" ||
		rawURI == "/favicon.svg" ||
		strings.HasPrefix(rawURI, "/api/v1/dashboard/") ||
		strings.HasPrefix(rawURI, "/_aegis/") ||
		staticOrAssetRegex.MatchString(rawURI)
}

func extractHost(r *http.Request, fallback string) string {
	h := r.Header.Get("X-Forwarded-Host")
	if h == "" {
		h = r.Host
	}
	h = strings.TrimSpace(strings.SplitN(h, ",", 2)[0])
	h = strings.SplitN(h, ":", 2)[0]
	if h == "" {
		return fallback
	}
	return h
}

func randomHex6() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
