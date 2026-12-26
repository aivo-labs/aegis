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
	corazaEng, err := waf.NewCorazaEngine(1)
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
		NodeMode:                 "control-plane",
	}
	ipRep := quarantine.NewIPReputationManager(nil)
	state := domain.NewGateState(true, 32768, false, false, false)
	inspector := waf.NewCompositeInspector(corazaEng, ipRep, state.MaxPayloadBytes)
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
}
