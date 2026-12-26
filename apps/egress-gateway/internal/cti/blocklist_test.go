package cti

import "testing"

func TestManager_DefaultCrowdSecAndDynamicMutations(t *testing.T) {
	mgr := NewManager(nil)

	if !mgr.IsBlocked("c2-beacon.random-domain.top") {
		t.Fatal("expected default CrowdSec C2 domain to be blocked")
	}
	if !mgr.IsBlocked("C2-BEACON.RANDOM-DOMAIN.TOP.") {
		t.Fatal("expected case-insensitive trailing-dot match to be blocked")
	}
	if mgr.IsBlocked("api.github.com") {
		t.Fatal("expected legitimate domain api.github.com not to be blocked")
	}

	mgr.AddDomain("evil-custom.example")
	if !mgr.IsBlocked("evil-custom.example") {
		t.Fatal("expected dynamically added domain to be blocked")
	}

	mgr.RemoveDomain("evil-custom.example")
	if mgr.IsBlocked("evil-custom.example") {
		t.Fatal("expected removed domain not to be blocked")
	}
}

func TestManager_OastAndLotcDetection(t *testing.T) {
	mgr := NewManager(nil)

	oast := mgr.MatchOastOrLotc("abc123.oast.pro")
	if !oast.Matched || oast.Category != "OAST_BLIND_CALLBACK" || oast.MatchedSuffix != "oast.pro" {
		t.Fatalf("unexpected OAST match result: %+v", oast)
	}
	if !mgr.IsBlocked("abc123.oast.pro") {
		t.Fatal("expected OAST callback domain to be blocked")
	}

	lotc := mgr.MatchOastOrLotc("demo-tunnel.ngrok-free.app.")
	if !lotc.Matched || lotc.Category != "LOTC_EXFIL_TUNNEL" || lotc.MatchedSuffix != "ngrok-free.app" {
		t.Fatalf("unexpected LOTC match result: %+v", lotc)
	}

	clean := mgr.MatchOastOrLotc("docs.aivo.fr")
	if clean.Matched {
		t.Fatalf("expected clean domain not to match OAST/LOTC: %+v", clean)
	}
}

func TestManager_ExfilPatternRegex(t *testing.T) {
	mgr := NewManager(nil)

	if !mgr.MatchesExfilPattern("reverse-shell.evil-host.net") {
		t.Fatal("expected reverse-shell pattern to match")
	}
	if !mgr.MatchesExfilPattern("dnscat.tunnel.example.org") {
		t.Fatal("expected dnscat pattern to match")
	}
	if mgr.MatchesExfilPattern("cdn.cloudflare.com") {
		t.Fatal("expected clean domain not to match exfil regex")
	}
}
