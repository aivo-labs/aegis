package service

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aivo-labs/aegis/backend/internal/domain"
)

func TestCveService_GetFeed(t *testing.T) {
	svc := NewCveService()

	// 1. Test FR par défaut
	feedFR := svc.GetFeed()
	if len(feedFR) == 0 {
		t.Fatalf("GetFeed() returned empty slice")
	}

	var php2ShellFR *domain.CVEWarning
	for _, cve := range feedFR {
		if cve.ID == "CVE-2026-109618" {
			found := cve
			php2ShellFR = &found
			break
		}
	}
	if php2ShellFR == nil {
		t.Fatalf("Expected CVE-2026-109618 in FR feed")
	}
	if php2ShellFR.Severity != "CRITICAL" {
		t.Errorf("Expected CRITICAL severity, got %s", php2ShellFR.Severity)
	}
	if !php2ShellFR.BlockedByAegis {
		t.Errorf("Expected BlockedByAegis = true")
	}
	if !strings.Contains(php2ShellFR.Title, "Dépassement de tampon") {
		t.Errorf("Expected French title for CVE-2026-109618, got %q", php2ShellFR.Title)
	}
	if !strings.Contains(php2ShellFR.Remediation, "Activer le coupe-circuit") {
		t.Errorf("Expected French remediation for CVE-2026-109618, got %q", php2ShellFR.Remediation)
	}

	// 2. Test EN explicite
	feedEN := svc.GetFeed("en")
	if len(feedEN) != len(feedFR) {
		t.Errorf("Expected same count for EN feed (%d vs %d)", len(feedEN), len(feedFR))
	}

	var php2ShellEN *domain.CVEWarning
	for _, cve := range feedEN {
		if cve.ID == "CVE-2026-109618" {
			found := cve
			php2ShellEN = &found
			break
		}
	}
	if php2ShellEN == nil {
		t.Fatalf("Expected CVE-2026-109618 in EN feed")
	}
	if !strings.Contains(php2ShellEN.Title, "Volumetric Buffer/Heap Overflow") {
		t.Errorf("Expected English title for CVE-2026-109618, got %q", php2ShellEN.Title)
	}
	if !strings.Contains(php2ShellEN.Remediation, "Enable Aegis Gate 32 KB") {
		t.Errorf("Expected English remediation for CVE-2026-109618, got %q", php2ShellEN.Remediation)
	}
	if len(php2ShellEN.RootFixProcedure) == 0 || !strings.Contains(php2ShellEN.RootFixProcedure[0], "Upgrade PHP packages") {
		t.Errorf("Expected English root fix procedure, got %+v", php2ShellEN.RootFixProcedure)
	}

	// 3. Test VerifyCoverage
	report := svc.VerifyCoverage("en")
	if !report.AllProceduresDocumented {
		t.Errorf("Expected all CVEs in catalog to have RootFixProcedure and VerificationProbe documented")
	}
	if report.CoveredVirtualPatchCount < 6 {
		t.Errorf("Expected at least 6 CVEs covered by Virtual Patch, got %d", report.CoveredVirtualPatchCount)
	}
	if report.HostPatchRequiredCount < 1 {
		t.Errorf("Expected at least 1 CVE classified as HOST_PATCH_REQUIRED, got %d", report.HostPatchRequiredCount)
	}

	// 4. Test Active Rules
	rulesEN := svc.GetActiveRules("en")
	if !strings.Contains(rulesEN["WAF-413-VOLUMETRIC"], "volumetric circuit-breaker") {
		t.Errorf("Expected English text for WAF-413-VOLUMETRIC, got %q", rulesEN["WAF-413-VOLUMETRIC"])
	}
	rulesFR := svc.GetActiveRules("fr")
	if !strings.Contains(rulesFR["WAF-413-VOLUMETRIC"], "Coupe-circuit volumétrique") {
		t.Errorf("Expected French text for WAF-413-VOLUMETRIC, got %q", rulesFR["WAF-413-VOLUMETRIC"])
	}
}

func TestCveService_SyncCertFrFromReader(t *testing.T) {
	svc := NewCveService()

	// Mock RSS 2.0 CERT-FR
	mockXML := `<?xml version="1.0" encoding="utf-8"?>
<rss version="2.0">
  <channel>
    <title>Alertes de sécurité CERT-FR</title>
    <lastBuildDate>Wed, 18 Nov 2026 18:00:00 +0100</lastBuildDate>
    <item>
      <title>[CERTFR-2026-ALE-016] Vulnérabilité dans Keycloak (Java4Shell CVE-2026-114938)</title>
      <link>https://www.cert.cyber.gouv.fr/alerte/CERTFR-2026-ALE-016/</link>
      <description>Une vulnérabilité critique CVE-2026-114938 a été identifiée.</description>
      <pubDate>Wed, 18 Nov 2026 12:00:00 +0100</pubDate>
    </item>
    <item>
      <title>[CERTFR-2026-ALE-099] Multiples vulnérabilités dans ExempleLib (CVE-2026-99999)</title>
      <link>https://www.cert.cyber.gouv.fr/alerte/CERTFR-2026-ALE-099/</link>
      <description>Exécution de code arbitraire critique dans ExempleLib sous condition réseau.</description>
      <pubDate>Wed, 18 Nov 2026 14:00:00 +0100</pubDate>
    </item>
  </channel>
</rss>`

	report, err := svc.SyncCertFrFromReader(strings.NewReader(mockXML), "fr")
	if err != nil {
		t.Fatalf("SyncCertFrFromReader failed: %v", err)
	}

	if report.AlertsParsed != 2 {
		t.Errorf("Expected 2 alerts parsed, got %d", report.AlertsParsed)
	}
	if report.AlreadyCurated < 1 {
		t.Errorf("Expected at least 1 already curated CVE (CVE-2026-114938), got %d", report.AlreadyCurated)
	}
	if report.NewIngested != 1 {
		t.Errorf("Expected 1 new ingested CVE (CVE-2026-99999), got %d", report.NewIngested)
	}

	// Vérifier l'apparition dans GetFeed
	feed := svc.GetFeed("fr")
	var newCve *domain.CVEWarning
	for _, c := range feed {
		if c.ID == "CVE-2026-99999" {
			found := c
			newCve = &found
			break
		}
	}

	if newCve == nil {
		t.Fatalf("Expected CVE-2026-99999 in feed after sync")
	}
	if newCve.CoverageStatus != "PENDING_VERIFICATION" {
		t.Errorf("Expected CoverageStatus PENDING_VERIFICATION, got %s", newCve.CoverageStatus)
	}
	if !strings.Contains(newCve.VirtualPatchSummary, "Procédure en cours de vérification") {
		t.Errorf("Expected summary mentioning procedure en cours de vérification, got %q", newCve.VirtualPatchSummary)
	}
	if newCve.Severity != "CRITICAL" {
		t.Errorf("Expected CRITICAL severity, got %s", newCve.Severity)
	}

	// Vérifier CoverageReport
	covReport := svc.VerifyCoverage("fr")
	if covReport.PendingVerificationCount != 1 {
		t.Errorf("Expected 1 pending verification, got %d", covReport.PendingVerificationCount)
	}
}

func TestAuditService_DriftAndRemediation(t *testing.T) {
	prev := domain.PassiveAuditResult{
		Domain:        "aegis.aivo.fr",
		SecurityScore: 95,
		SecurityGrade: "A",
		PostQuantum: domain.PQCAnalysis{
			PostQuantumReady: true,
			NegotiatedCurve:  "X25519MLKEM768 (0x11ec)",
		},
		HeadersAnalysis: []domain.HeaderCheck{
			{Header: "Strict-Transport-Security", Present: true},
			{Header: "Content-Security-Policy", Present: true},
		},
	}

	curr := domain.PassiveAuditResult{
		Domain:        "aegis.aivo.fr",
		SecurityScore: 68,
		SecurityGrade: "C",
		PostQuantum: domain.PQCAnalysis{
			PostQuantumReady: false,
			NegotiatedCurve:  "X25519",
		},
		HeadersAnalysis: []domain.HeaderCheck{
			{Header: "Strict-Transport-Security", Present: true},
			{Header: "Content-Security-Policy", Present: false},
		},
		CVEWarnings: []domain.CVEWarning{
			{ID: "CVE-2026-109618", Severity: "CRITICAL"},
		},
	}

	drifts := EvaluatePostureDrift(prev, curr)
	if len(drifts) < 3 {
		t.Fatalf("Expected at least 3 drift alerts (score, PQC, header, CVE), got %d: %+v", len(drifts), drifts)
	}

	snippets := GenerateGuidedRemediationSnippets(curr)
	for _, key := range []string{"traefik", "nginx", "caddy", "apache_php"} {
		if !strings.Contains(snippets[key], "X-Content-Type-Options") && !strings.Contains(snippets[key], "contentTypeNosniff") {
			t.Errorf("Expected security headers in snippet %s", key)
		}
	}

	auditSvc := NewAuditService(nil)
	cfg := auditSvc.UpdateScheduleConfig(true, "aegis.aivo.fr", 6)
	if !cfg.Enabled || cfg.IntervalHours != 6 || cfg.TargetDomain != "aegis.aivo.fr" {
		t.Errorf("Unexpected schedule config: %+v", cfg)
	}
}

func TestCveService_SyncCertFr_AvisAndJSONEnrichment(t *testing.T) {
	jsonHits := 0
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/alerte/feed/":
			w.Header().Set("Content-Type", "application/xml")
			_, _ = w.Write([]byte(`<?xml version="1.0" encoding="utf-8"?><rss version="2.0"><channel><title>Alertes</title></channel></rss>`))
		case "/avis/feed/":
			w.Header().Set("Content-Type", "application/xml")
			_, _ = w.Write([]byte(`<?xml version="1.0" encoding="utf-8"?>
<rss version="2.0"><channel><title>CERT-FR Avis</title>
  <item>
    <title>Vulnérabilité dans Keycloak (17 décembre 2026)</title>
    <link>` + srv.URL + `/avis/CERTFR-2026-AVI-1744/</link>
    <description>Une vulnérabilité a été découverte dans Keycloak. Elle permet à un attaquant de provoquer un contournement de la politique de sécurité.</description>
    <pubDate>Thu, 17 Dec 2026 00:00:00 +0000</pubDate>
  </item>
</channel></rss>`))
		case "/avis/CERTFR-2026-AVI-1744/json/":
			jsonHits++
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"reference": "CERTFR-2026-AVI-1744",
				"title": "Vulnérabilité dans Keycloak",
				"summary": "Une vulnérabilité a été découverte dans Keycloak. Elle permet à un attaquant de provoquer un contournement de la politique de sécurité.",
				"content": "| [CVE-2026-127227](https://www.cve.org/CVERecord?id=CVE-2026-127227) | [9.8](https://nvd.nist.gov) |",
				"cves": [{"name": "CVE-2026-127227", "url": "https://www.cve.org/CVERecord?id=CVE-2026-127227"}],
				"affected_systems": [{"description": "Keycloak versions antérieures à 26.8.3", "product": {"name": "Keycloak", "vendor": {"name": "Keycloak"}}}]
			}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	svc := NewCveService()
	svc.certFrURL = srv.URL + "/alerte/feed/"
	svc.certFrAvisURL = srv.URL + "/avis/feed/"

	report, err := svc.SyncCertFr(context.Background(), "fr")
	if err != nil {
		t.Fatalf("SyncCertFr failed: %v", err)
	}
	if report.NewIngested != 1 {
		t.Fatalf("Expected 1 newly ingested CVE from Avis feed, got %d", report.NewIngested)
	}

	var found *domain.CVEWarning
	for _, c := range svc.GetFeed("fr") {
		if c.ID == "CVE-2026-127227" {
			cp := c
			found = &cp
			break
		}
	}
	if found == nil {
		t.Fatalf("Expected CVE-2026-127227 (CERTFR-2026-AVI-1744) in feed")
	}
	if found.CVSS != "9.8" {
		t.Errorf("Expected CVSS 9.8, got %s", found.CVSS)
	}
	if found.Severity != "CRITICAL" {
		t.Errorf("Expected CRITICAL severity for CVSS 9.8, got %s", found.Severity)
	}
	if !strings.Contains(found.Component, "Keycloak") || !strings.Contains(found.Component, "CERTFR-2026-AVI-1744") {
		t.Errorf("Unexpected component: %q", found.Component)
	}
	if !strings.Contains(found.AffectedVersions, "26.8.3") {
		t.Errorf("Expected affected version < 26.8.3, got %q", found.AffectedVersions)
	}

	// Second sync must be idempotent and skip redundant JSON fetch
	report2, err := svc.SyncCertFr(context.Background(), "fr")
	if err != nil {
		t.Fatalf("Second SyncCertFr failed: %v", err)
	}
	if report2.NewIngested != 0 {
		t.Errorf("Expected 0 newly ingested on second sync, got %d", report2.NewIngested)
	}
	if jsonHits != 1 {
		t.Errorf("Expected JSON endpoint to be called once, got %d", jsonHits)
	}
}
