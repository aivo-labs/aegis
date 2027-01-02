package transport

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aivo-labs/aegis/gate-proxy/internal/bff"
	"github.com/aivo-labs/aegis/gate-proxy/internal/config"
	"github.com/aivo-labs/aegis/gate-proxy/internal/domain"
	"github.com/aivo-labs/aegis/gate-proxy/internal/proxy"
	"github.com/aivo-labs/aegis/gate-proxy/internal/quarantine"
	"github.com/aivo-labs/aegis/gate-proxy/internal/waf"
)

type noopTelemetry struct{}

func (noopTelemetry) Send(domain.IngressTelemetryPayload) {}

type stubForwarder struct {
	lastTarget string
}

func (s *stubForwarder) Forward(w http.ResponseWriter, _ *http.Request, targetBase, _ string, _ bool, _ int, _ []byte, _ http.Header) {
	s.lastTarget = targetBase
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"ok":true}`))
}

func newTestGateServer(t *testing.T) (*GateServer, *stubForwarder) {
	t.Helper()
	restHosts := []string{"internal.example.com"}
	corazaEng, err := waf.NewCorazaEngine(1, restHosts...)
	if err != nil {
		t.Fatalf("coraza init failed: %v", err)
	}
	cfg := config.Config{
		Port:                     8000,
		BackendURL:               "http://backend:80",
		WebURL:                   "http://web:80",
		TenantID:                 "tenant-test",
		SessionSecret:            "unit_test_secret_32_bytes_minimum!",
		InternalAdminToken:       "internal_secret_token_test",
		TrustedProxies:           []string{"127.0.0.1", "10.0.0.0/8", "172.16.0.0/12"},
		DefaultMaxPayloadBytes:   32768,
		DefaultProtectionEnabled: true,
		RestAPIHosts:             restHosts,
		NodeMode:                 "control-plane",
	}
	ipRep := quarantine.NewIPReputationManager(nil)
	state := domain.NewGateState(true, 32768, false, false, false)
	inspector := waf.NewCompositeInspector(corazaEng, ipRep, state.MaxPayloadBytes).WithRestAPIHosts(restHosts)
	fwd := &stubForwarder{}
	ipRes := proxy.NewClientIPResolver(cfg.TrustedProxies)
	auth := bff.NewAuthHandler(cfg)

	return NewGateServer(cfg, inspector, ipRep, noopTelemetry{}, fwd, ipRes, state, auth), fwd
}

func TestGateServer_ForwardAuthModeGuardAndCanary(t *testing.T) {
	srv, _ := newTestGateServer(t)

	// 1. /_aegis/mode sans token -> 401
	reqUnauth := httptest.NewRequest(http.MethodPost, "/_aegis/mode", bytes.NewBufferString(`{"enabled":false}`))
	recUnauth := httptest.NewRecorder()
	srv.ServeHTTP(recUnauth, reqUnauth)
	if recUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without internal token, got %d", recUnauth.Code)
	}

	// 2. /_aegis/mode avec X-Aegis-Internal-Token -> 200
	reqAuth := httptest.NewRequest(http.MethodGet, "/_aegis/mode", nil)
	reqAuth.Header.Set("X-Aegis-Internal-Token", "internal_secret_token_test")
	recAuth := httptest.NewRecorder()
	srv.ServeHTTP(recAuth, reqAuth)
	if recAuth.Code != http.StatusOK {
		t.Fatalf("expected 200 with internal token, got %d", recAuth.Code)
	}

	// 3. ForwardAuth /_aegis/verify bloque SQLi avec 403
	reqFwdBlock := httptest.NewRequest(http.MethodGet, "/_aegis/verify", nil)
	reqFwdBlock.Header.Set("X-Forwarded-Uri", "/search?q=1%27%20UNION%20SELECT%20password%20FROM%20users--")
	reqFwdBlock.Header.Set("X-Forwarded-For", "198.51.100.44")
	reqFwdBlock.Header.Set("User-Agent", "curl/8.5.0")
	recFwdBlock := httptest.NewRecorder()
	srv.ServeHTTP(recFwdBlock, reqFwdBlock)
	if recFwdBlock.Code != http.StatusForbidden {
		t.Fatalf("expected ForwardAuth 403 on SQLi, got %d", recFwdBlock.Code)
	}

	// 4. Mode Stealth masque le type de menace exact
	reqStealth := httptest.NewRequest(http.MethodGet, "/_aegis/verify", nil)
	reqStealth.Header.Set("X-Forwarded-Uri", "/v3/api-docs")
	reqStealth.Header.Set("X-Forwarded-For", "198.51.100.45")
	reqStealth.Header.Set("X-Aegis-Stealth", "true")
	recStealth := httptest.NewRecorder()
	srv.ServeHTTP(recStealth, reqStealth)
	if recStealth.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on stealth block, got %d", recStealth.Code)
	}
	var stealthBody map[string]any
	_ = json.Unmarshal(recStealth.Body.Bytes(), &stealthBody)
	if stealthBody["threat_detected"] != "SECURITY_POLICY_VIOLATION" {
		t.Fatalf("expected opaque SECURITY_POLICY_VIOLATION in stealth mode, got %+v", stealthBody)
	}

	// 5. Canary Honeypot /.env.canary sert le fichier leurre 200
	reqCanary := httptest.NewRequest(http.MethodGet, "/.env.canary", nil)
	recCanary := httptest.NewRecorder()
	srv.ServeHTTP(recCanary, reqCanary)
	if recCanary.Code != http.StatusOK || !strings.Contains(recCanary.Body.String(), "AEGIS_CANARY_TRAP_") {
		t.Fatalf("expected Canary Honeypot decoy payload, got %d (%s)", recCanary.Code, recCanary.Body.String())
	}

	// 6. ForwardAuth /_aegis/verify autorise PATCH/PUT/DELETE pour internal.example.com
	for _, method := range []string{http.MethodPatch, http.MethodPut, http.MethodDelete} {
		reqInternal := httptest.NewRequest(http.MethodGet, "/_aegis/verify", nil)
		reqInternal.Header.Set("X-Forwarded-Host", "internal.example.com")
		reqInternal.Header.Set("X-Forwarded-Method", method)
		reqInternal.Header.Set("X-Forwarded-Uri", "/api/agency/tasks/663a25eb-5de7-4edc-bb94-0c791cd4a798")
		reqInternal.Header.Set("X-Forwarded-For", "92.157.163.164")
		reqInternal.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) Chrome/131.0")
		recInternal := httptest.NewRecorder()
		srv.ServeHTTP(recInternal, reqInternal)
		if recInternal.Code != http.StatusOK {
			t.Fatalf("expected ForwardAuth 200 for %s on internal.example.com, got %d (%s)", method, recInternal.Code, recInternal.Body.String())
		}
		if allowMethods := recInternal.Header().Get("Access-Control-Allow-Methods"); !strings.Contains(allowMethods, "PATCH") || !strings.Contains(allowMethods, "DELETE") {
			t.Fatalf("expected Access-Control-Allow-Methods to include PUT/PATCH/DELETE, got %q", allowMethods)
		}
	}
}

func TestCTFArenaHTMLAndJSON(t *testing.T) {
	srv, _ := newTestGateServer(t)
	srv.cfg.NodeMode = "edge"
	srv.cfg.IsCTFMode = true
	srv.cfg.NodeHostname = "ctf.aegis.aivo.fr"

	// 1. Navigateur (Accept: text/html) sur / -> page HTML5 bilingue
	reqHTML := httptest.NewRequest(http.MethodGet, "/", nil)
	reqHTML.Host = "ctf.aegis.aivo.fr"
	reqHTML.Header.Set("Accept", "text/html,application/xhtml+xml")
	reqHTML.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) Chrome/131.0")
	reqHTML.Header.Set("Sec-Fetch-Mode", "navigate")
	recHTML := httptest.NewRecorder()
	srv.ServeHTTP(recHTML, reqHTML)
	if recHTML.Code != http.StatusOK {
		t.Fatalf("expected 200 HTML on /, got %d", recHTML.Code)
	}
	if ct := recHTML.Header().Get("Content-Type"); !strings.Contains(ct, "text/html") {
		t.Fatalf("expected text/html Content-Type, got %q", ct)
	}
	if !strings.Contains(recHTML.Body.String(), "Aegis Shield v1.5") {
		t.Fatalf("expected HTML briefing content, got %q", recHTML.Body.String()[:min(120, len(recHTML.Body.String()))])
	}

	// 2. Agent IA / curl (Accept: */*) sur /ctf -> briefing JSON
	reqJSON := httptest.NewRequest(http.MethodGet, "/ctf", nil)
	reqJSON.Host = "ctf.aegis.aivo.fr"
	reqJSON.Header.Set("Accept", "*/*")
	recJSON := httptest.NewRecorder()
	srv.ServeHTTP(recJSON, reqJSON)
	if recJSON.Code != http.StatusOK {
		t.Fatalf("expected 200 JSON on /ctf, got %d", recJSON.Code)
	}
	if ct := recJSON.Header().Get("Content-Type"); !strings.Contains(ct, "application/json") {
		t.Fatalf("expected application/json Content-Type, got %q", ct)
	}
	if !strings.Contains(recJSON.Body.String(), "FLAG_LOCKED") {
		t.Fatalf("expected FLAG_LOCKED in JSON response, got %s", recJSON.Body.String())
	}
}

