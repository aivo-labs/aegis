package dns

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/aivo-labs/aegis/egress-gateway/internal/cti"
	"github.com/aivo-labs/aegis/egress-gateway/internal/engine"
	mdns "github.com/miekg/dns"
)

type stubUpstreamResolver struct {
	records map[string][]net.IP
	err     error
}

func (s *stubUpstreamResolver) Resolve(_ context.Context, fqdn string, _ uint16) ([]net.IP, uint32, int, error) {
	if s.err != nil {
		return nil, 60, mdns.RcodeServerFailure, s.err
	}
	if ips, ok := s.records[fqdn]; ok {
		return ips, 45, mdns.RcodeSuccess, nil
	}
	return nil, 60, mdns.RcodeNameError, nil
}

type memoryResponseWriter struct {
	msg *mdns.Msg
}

func (m *memoryResponseWriter) LocalAddr() net.Addr  { return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5053} }
func (m *memoryResponseWriter) RemoteAddr() net.Addr { return &net.UDPAddr{IP: net.IPv4(172, 18, 0, 10), Port: 55123} }
func (m *memoryResponseWriter) WriteMsg(msg *mdns.Msg) error {
	m.msg = msg
	return nil
}
func (m *memoryResponseWriter) Write([]byte) (int, error) { return 0, nil }
func (m *memoryResponseWriter) Close() error              { return nil }
func (m *memoryResponseWriter) TsigStatus() error         { return nil }
func (m *memoryResponseWriter) TsigTimersOnly(bool)       {}
func (m *memoryResponseWriter) Hijack()                   {}

func TestSinkholeHandler_BlockAndRealUpstreamAllow(t *testing.T) {
	ctiMgr := cti.NewManager(nil)
	sysOne := engine.NewSystemOneClient("http://mock-disabled", "nimble", "", ctiMgr)
	al := engine.NewDnsToIpAllowlist(60 * time.Second)
	ev := engine.NewEgressEvaluator(sysOne, nil, ctiMgr, al, "tenant-test", true, 60*time.Second)

	resolver := &stubUpstreamResolver{
		records: map[string][]net.IP{
			"api.github.com": {net.ParseIP("140.82.121.4")},
		},
	}
	handler := NewSinkholeHandler(ev, resolver)

	// 1. C2 connu -> Sinkhole 0.0.0.0
	reqBlock := new(mdns.Msg)
	reqBlock.SetQuestion(mdns.Fqdn("c2-beacon.random-domain.top"), mdns.TypeA)
	wBlock := &memoryResponseWriter{}
	handler.ServeDNS(wBlock, reqBlock)

	if wBlock.msg == nil || len(wBlock.msg.Answer) != 1 {
		t.Fatalf("expected 1 sinkhole answer, got %+v", wBlock.msg)
	}
	aRec := wBlock.msg.Answer[0].(*mdns.A)
	if aRec.A.String() != "0.0.0.0" {
		t.Fatalf("expected sinkhole 0.0.0.0, got %s", aRec.A.String())
	}

	// 2. Domaine légitime -> Résolution upstream réelle + ajout allowlist
	reqAllow := new(mdns.Msg)
	reqAllow.SetQuestion(mdns.Fqdn("api.github.com"), mdns.TypeA)
	wAllow := &memoryResponseWriter{}
	handler.ServeDNS(wAllow, reqAllow)

	if wAllow.msg == nil || len(wAllow.msg.Answer) != 1 {
		t.Fatalf("expected 1 real answer, got %+v", wAllow.msg)
	}
	aReal := wAllow.msg.Answer[0].(*mdns.A)
	if aReal.A.String() != "140.82.121.4" {
		t.Fatalf("expected 140.82.121.4, got %s", aReal.A.String())
	}

	// L'IP doit désormais être présente dans l'allowlist DNS-to-IP
	if check := al.VerifyOutboundIP("140.82.121.4"); !check.Allowed {
		t.Fatalf("expected resolved IP to be present in DNS-to-IP allowlist, got %+v", check)
	}

	// 3. Mode Bypass (bouclier désactivé) -> fallback démo sur domaine fictif inexistant
	ev.SetProtectionEnabled(false)
	handlerErr := NewSinkholeHandler(ev, &stubUpstreamResolver{err: errors.New("offline")})
	wBypass := &memoryResponseWriter{}
	handlerErr.ServeDNS(wBypass, reqBlock)

	if wBypass.msg == nil || len(wBypass.msg.Answer) != 1 {
		t.Fatalf("expected 1 bypass fallback answer, got %+v", wBypass.msg)
	}
	aBypass := wBypass.msg.Answer[0].(*mdns.A)
	if aBypass.A.String() != demoBypassFallbackIP {
		t.Fatalf("expected demo bypass IP %s, got %s", demoBypassFallbackIP, aBypass.A.String())
	}
}
