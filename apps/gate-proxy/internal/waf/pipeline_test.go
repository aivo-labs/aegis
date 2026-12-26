package waf

import (
	"net/http"
	"strings"
	"testing"

	"github.com/aivo-labs/aegis/gate-proxy/internal/domain"
	"github.com/aivo-labs/aegis/gate-proxy/internal/quarantine"
)

func TestCompositeInspector_CorazaCRSv4AndAntiArtex(t *testing.T) {
	corazaEng, err := NewCorazaEngine(1)
	if err != nil {
		t.Fatalf("failed to init Coraza OWASP CRS v4: %v", err)
	}
	ipRep := quarantine.NewIPReputationManager(nil)
	inspector := NewCompositeInspector(corazaEng, ipRep, func() int { return 32768 })

	// 1. Règle 0 : HTTP 413 évalué AVANT la blacklist IP
	ipRep.Ban("185.220.101.99", 0, "Test ban", "MANUAL_SOC")
	v413 := inspector.Inspect(domain.InspectionContext{
		URL:        "/api/v1/upload-stream",
		Method:     http.MethodPost,
		Headers:    http.Header{"User-Agent": {"PHP2Shell-Exploit/1.0"}},
		ByteLength: 40000,
		ClientIP:   "185.220.101.99",
	})
	if !v413.Blocked || v413.HTTPStatus != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected HTTP 413 before IP blacklist, got %+v", v413)
	}

	// 2. HTTP 431 sur en-tête surdimensionné (> 4 Ko)
	v431 := inspector.Inspect(domain.InspectionContext{
		URL:      "/api/v1/test",
		Method:   http.MethodGet,
		Headers:  http.Header{"X-Evil": {strings.Repeat("A", 5000)}},
		ClientIP: "194.200.5.10",
	})
	if !v431.Blocked || v431.HTTPStatus != http.StatusRequestHeaderFieldsTooLarge {
		t.Fatalf("expected HTTP 431 on oversized header, got %+v", v431)
	}

	// 3. Coraza OWASP CRS v4 — SQLi
	vSQLi := inspector.Inspect(domain.InspectionContext{
		URL:      "/api/v1/search?q=1%27%20UNION%20SELECT%20username,password%20FROM%20users--",
		Method:   http.MethodGet,
		Headers:  http.Header{"User-Agent": {"curl/8.5.0"}, "Host": {"aegis.aivo.fr"}},
		ClientIP: "91.240.118.22",
	})
	if !vSQLi.Blocked || vSQLi.HTTPStatus != http.StatusForbidden || vSQLi.ThreatType != "SQL_INJECTION" {
		t.Fatalf("expected Coraza CRS v4 SQL_INJECTION, got %+v", vSQLi)
	}

	// 4. Coraza OWASP CRS v4 — Path Traversal / LFI
	vLFI := inspector.Inspect(domain.InspectionContext{
		URL:      "/documents/download?file=../../../../etc/passwd",
		Method:   http.MethodGet,
		Headers:  http.Header{"User-Agent": {"curl/8.5.0"}, "Host": {"aegis.aivo.fr"}},
		ClientIP: "45.155.205.10",
	})
	if !vLFI.Blocked || vLFI.HTTPStatus != http.StatusForbidden || (vLFI.ThreatType != "PATH_TRAVERSAL_LFI" && vLFI.ThreatType != "COMMAND_INJECTION_RCE") {
		t.Fatalf("expected Coraza CRS v4 PATH_TRAVERSAL_LFI/RCE, got %+v", vLFI)
	}

	// 5. Coraza OWASP CRS v4 — RCE
	vRCE := inspector.Inspect(domain.InspectionContext{
		URL:      "/api/v1/backup?action=export;%20cat%20/etc/shadow",
		Method:   http.MethodGet,
		Headers:  http.Header{"User-Agent": {"curl/8.5.0"}, "Host": {"aegis.aivo.fr"}},
		ClientIP: "193.32.162.88",
	})
	if !vRCE.Blocked || vRCE.HTTPStatus != http.StatusForbidden || vRCE.ThreatType != "COMMAND_INJECTION_RCE" {
		t.Fatalf("expected Coraza CRS v4 COMMAND_INJECTION_RCE, got %+v", vRCE)
	}

	// 6. Coraza OWASP CRS v4 — XSS
	vXSS := inspector.Inspect(domain.InspectionContext{
		URL:      "/comments?input=%3Cscript%3Ealert(%27pwned%27)%3C/script%3E",
		Method:   http.MethodGet,
		Headers:  http.Header{"User-Agent": {"curl/8.5.0"}, "Host": {"aegis.aivo.fr"}},
		ClientIP: "103.145.13.4",
	})
	if !vXSS.Blocked || vXSS.HTTPStatus != http.StatusForbidden || vXSS.ThreatType != "XSS_ATTEMPT" {
		t.Fatalf("expected Coraza CRS v4 XSS_ATTEMPT, got %+v", vXSS)
	}

	// 7. Anti-Artex — Canary Token Tripwire
	vCanary := inspector.Inspect(domain.InspectionContext{
		URL:      "/api/v1/profile",
		Method:   http.MethodGet,
		Headers:  http.Header{"Authorization": {"Bearer ak_live_aegis_canary_9f8e7d6c5b4a3210"}, "Host": {"aegis.aivo.fr"}},
		ClientIP: "198.51.100.20",
	})
	if !vCanary.Blocked || vCanary.ThreatType != "CANARY_TOKEN_TRIPWIRE_TRIGGERED" {
		t.Fatalf("expected Anti-Artex Canary Tripwire, got %+v", vCanary)
	}

	// 8. Anti-Artex — API Schema Lockdown
	vSchema := inspector.Inspect(domain.InspectionContext{
		URL:      "/v3/api-docs",
		Method:   http.MethodGet,
		Headers:  http.Header{"User-Agent": {"Mozilla/5.0"}, "Host": {"aegis.aivo.fr"}},
		ClientIP: "198.51.100.21",
	})
	if !vSchema.Blocked || vSchema.ThreatType != "API_SCHEMA_RECON_BLOCKED" {
		t.Fatalf("expected API schema lockdown, got %+v", vSchema)
	}

	// 9. Trafic légitime conforme -> ALLOW 200
	vClean := inspector.Inspect(domain.InspectionContext{
		URL:      "/api/v1/dashboard/summary",
		Method:   http.MethodGet,
		Headers:  http.Header{"User-Agent": {"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36"}, "Host": {"aegis.aivo.fr"}},
		ClientIP: "194.200.5.12",
	})
	if vClean.Blocked || vClean.HTTPStatus != http.StatusOK {
		t.Fatalf("expected legitimate API traffic ALLOW, got %+v", vClean)
	}

	// 10. Non-régression : GET navigateur avec paramètres encodés ne doit JAMAIS déclencher 920170 ni Auto-Jail
	vEncodedGet := inspector.Inspect(domain.InspectionContext{
		URL:      "/fr/blog?search=s%C3%A9curit%C3%A9%20cloud&page=1",
		Method:   http.MethodGet,
		Headers:  http.Header{"User-Agent": {"Mozilla/5.0 (X11; Linux x86_64) Chrome/131.0"}, "Host": {"aivo.fr"}},
		ClientIP: "92.157.163.164",
	})
	if vEncodedGet.Blocked {
		t.Fatalf("expected encoded browser GET to ALLOW, got %+v", vEncodedGet)
	}

	// 11. Non-régression : Traefik ForwardAuth POST avec Content-Length mais RawBody vide ne doit PAS bloquer
	vFwdPost := inspector.Inspect(domain.InspectionContext{
		URL:    "/api/contact",
		Method: http.MethodPost,
		Headers: http.Header{
			"User-Agent":     {"Mozilla/5.0 (X11; Linux x86_64) Chrome/131.0"},
			"Host":           {"aivo.fr"},
			"Content-Length": {"420"},
			"Content-Type":   {"application/json"},
		},
		RawBody:  "",
		ClientIP: "92.157.163.164",
	})
	if vFwdPost.Blocked {
		t.Fatalf("expected ForwardAuth POST without body to ALLOW, got %+v", vFwdPost)
	}
}
