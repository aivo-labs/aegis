package transport

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/aivo-labs/aegis/egress-gateway/internal/cti"
	"github.com/aivo-labs/aegis/egress-gateway/internal/engine"
)

func newTestHTTPHandler() http.Handler {
	ctiMgr := cti.NewManager(nil)
	sysOne := engine.NewSystemOneClient("http://mock-disabled", "nimble", "", ctiMgr)
	al := engine.NewDnsToIpAllowlist(60 * time.Second)
	ev := engine.NewEgressEvaluator(sysOne, nil, ctiMgr, al, "tenant-test", true, 60*time.Second)
	return NewHTTPServer(ev, 5053, "nimble").Handler
}

func TestHTTPServer_HealthModeInspectAndVerifyConnection(t *testing.T) {
	h := newTestHTTPHandler()

	// 1. /health
	req := httptest.NewRequest(http.MethodGet, "/health", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /health, got %d", rec.Code)
	}

	// 2. /inspect sur reverse-shell C2 -> 403 BLOCK
	reqInspect := httptest.NewRequest(http.MethodPost, "/inspect", bytes.NewBufferString(`{"fqdn":"reverse-shell.cobaltstrike-beacon.cc","client_ip":"172.28.0.42"}`))
	recInspect := httptest.NewRecorder()
	h.ServeHTTP(recInspect, reqInspect)
	if recInspect.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on malicious /inspect, got %d (%s)", recInspect.Code, recInspect.Body.String())
	}

	// 3. /api/v1/egress/verify-connection sur IP publique non autorisée -> 403
	reqVerify := httptest.NewRequest(http.MethodPost, "/api/v1/egress/verify-connection", bytes.NewBufferString(`{"dest_ip":"185.220.101.99","dest_port":4444}`))
	recVerify := httptest.NewRecorder()
	h.ServeHTTP(recVerify, reqVerify)
	if recVerify.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on direct IP reverse shell, got %d", recVerify.Code)
	}

	// 4. POST /mode {protection_enabled: false} puis /inspect -> 200 BYPASS
	reqMode := httptest.NewRequest(http.MethodPost, "/mode", bytes.NewBufferString(`{"protection_enabled":false}`))
	recMode := httptest.NewRecorder()
	h.ServeHTTP(recMode, reqMode)
	if recMode.Code != http.StatusOK {
		t.Fatalf("expected 200 on POST /mode, got %d", recMode.Code)
	}

	var modeResp map[string]any
	_ = json.Unmarshal(recMode.Body.Bytes(), &modeResp)
	if modeResp["protection_enabled"] != false {
		t.Fatalf("expected protection_enabled=false, got %+v", modeResp)
	}

	reqBypass := httptest.NewRequest(http.MethodPost, "/inspect", bytes.NewBufferString(`{"fqdn":"reverse-shell.cobaltstrike-beacon.cc"}`))
	recBypass := httptest.NewRecorder()
	h.ServeHTTP(recBypass, reqBypass)
	if recBypass.Code != http.StatusOK {
		t.Fatalf("expected 200 on bypassed /inspect, got %d", recBypass.Code)
	}
}
