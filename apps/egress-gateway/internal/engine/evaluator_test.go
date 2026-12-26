package engine

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/aivo-labs/aegis/egress-gateway/internal/cti"
	"github.com/aivo-labs/aegis/egress-gateway/internal/domain"
)

type spyTelemetryReporter struct {
	events []domain.TelemetryPayload
}

func (s *spyTelemetryReporter) Send(_ context.Context, payload domain.TelemetryPayload) bool {
	s.events = append(s.events, payload)
	return true
}

func TestCalculateShannonEntropy(t *testing.T) {
	low := CalculateShannonEntropy("google.com")
	if low >= 3.55 {
		t.Fatalf("expected low entropy for google.com, got %.2f", low)
	}

	high := CalculateShannonEntropy("a8f93bc01d9f4e2a.xyz")
	if high < 3.55 {
		t.Fatalf("expected high entropy for DGA domain, got %.2f", high)
	}
}

func TestDnsToIpAllowlist_LifecycleAndPrivateIPs(t *testing.T) {
	now := time.Now()
	al := NewDnsToIpAllowlist(60 * time.Second)
	al.nowFunc = func() time.Time { return now }

	// IP interne RFC1918 toujours autorisée
	priv := al.VerifyOutboundIP("172.18.0.5:80")
	if !priv.Allowed || priv.ThreatType != "CLEAN_INTERNAL_EGRESS" {
		t.Fatalf("expected private IP allowed, got %+v", priv)
	}

	// IP publique inconnue bloquée
	unauth := al.VerifyOutboundIP("185.220.101.99:4444")
	if unauth.Allowed || unauth.ThreatType != "DIRECT_IP_REVERSE_SHELL_BLOCKED" {
		t.Fatalf("expected unverified public IP blocked, got %+v", unauth)
	}

	// Autorisation suite à une résolution DNS légitime
	al.AuthorizeResolvedIP("140.82.121.4", "api.github.com", 30*time.Second)
	okRes := al.VerifyOutboundIP("140.82.121.4")
	if !okRes.Allowed || okRes.FQDN != "api.github.com" {
		t.Fatalf("expected authorized IP allowed, got %+v", okRes)
	}

	// Expiration après TTL
	now = now.Add(31 * time.Second)
	expired := al.VerifyOutboundIP("140.82.121.4")
	if expired.Allowed {
		t.Fatalf("expected expired IP to be blocked again, got %+v", expired)
	}
}

func TestEgressEvaluator_LevelsAndProtectionToggle(t *testing.T) {
	ctiMgr := cti.NewManager(nil)
	sysOne := NewSystemOneClient("http://mock-disabled", "nimble", "", ctiMgr)
	al := NewDnsToIpAllowlist(60 * time.Second)
	ev := NewEgressEvaluator(sysOne, nil, ctiMgr, al, "tenant-test", true, 60*time.Second)

	ctx := context.Background()

	// 1. OAST callback bloqué
	vOast := ev.ProcessQuery(ctx, "probe.interact.sh", "172.28.0.10", "dns_udp")
	if vOast.Action != domain.ActionBlock || vOast.ThreatType != "OAST_BLIND_EXPLOIT_CALLBACK_BLOCKED" {
		t.Fatalf("expected OAST block, got %+v", vOast)
	}

	// 2. CrowdSec C2 bloqué
	vC2 := ev.ProcessQuery(ctx, "c2-beacon.random-domain.top", "172.28.0.10", "dns_udp")
	if vC2.Action != domain.ActionBlock || vC2.ThreatType != "C2_KNOWN_THREAT_CTI" {
		t.Fatalf("expected CTI block, got %+v", vC2)
	}

	// 3. DGA haute entropie bloqué
	vDga := ev.ProcessQuery(ctx, "a8f93bc01d9f4e2a.xyz", "172.28.0.10", "dns_udp")
	if vDga.Action != domain.ActionBlock || vDga.ThreatType != "DGA_EXFILTRATION_DETECTED" {
		t.Fatalf("expected DGA block, got %+v", vDga)
	}

	// 4. Domaine légitime autorisé
	vClean := ev.ProcessQuery(ctx, "api.github.com", "172.28.0.10", "dns_udp")
	if vClean.Action != domain.ActionAllow {
		t.Fatalf("expected clean domain ALLOW, got %+v", vClean)
	}

	// 5. Enregistrement IP résolue puis vérification IP directe
	ev.AuthorizeResolvedIPs("api.github.com", []net.IP{net.ParseIP("140.82.121.4")}, 60*time.Second)
	vIPAllow := ev.VerifyIPConnection(ctx, "140.82.121.4", "172.28.0.10", 443)
	if vIPAllow.Action != domain.ActionAllow {
		t.Fatalf("expected resolved IP ALLOW, got %+v", vIPAllow)
	}

	// 6. Mode protection désactivé => BYPASS
	ev.SetProtectionEnabled(false)
	vBypass := ev.ProcessQuery(ctx, "c2-beacon.random-domain.top", "172.28.0.10", "dns_udp")
	if vBypass.Action != domain.ActionBypass || vBypass.ProtectionEnabled {
		t.Fatalf("expected BYPASS when protection disabled, got %+v", vBypass)
	}
}
