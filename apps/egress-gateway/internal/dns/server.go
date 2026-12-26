package dns

import (
	"context"
	"fmt"
	"log"
	"net"
	"strings"
	"time"

	"github.com/aivo-labs/aegis/egress-gateway/internal/domain"
	"github.com/aivo-labs/aegis/egress-gateway/internal/engine"
	mdns "github.com/miekg/dns"
)

const demoBypassFallbackIP = "93.184.216.34"

// SinkholeHandler traite les requêtes DNS UDP entrantes sur :5053 via miekg/dns.
type SinkholeHandler struct {
	evaluator engine.Evaluator
	resolver  UpstreamResolver
}

// NewSinkholeHandler crée un handler DNS combinant évaluation Egress et résolution amont réelle.
func NewSinkholeHandler(evaluator engine.Evaluator, resolver UpstreamResolver) *SinkholeHandler {
	return &SinkholeHandler{
		evaluator: evaluator,
		resolver:  resolver,
	}
}

// ServeDNS implémente dns.Handler de github.com/miekg/dns.
func (h *SinkholeHandler) ServeDNS(w mdns.ResponseWriter, r *mdns.Msg) {
	resp := new(mdns.Msg)
	resp.SetReply(r)
	resp.RecursionAvailable = true

	if len(r.Question) == 0 {
		_ = w.WriteMsg(resp)
		return
	}

	q := r.Question[0]
	fqdn := strings.TrimSuffix(strings.ToLower(q.Name), ".")
	clientIP := extractRemoteIP(w.RemoteAddr())

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	verdict := h.evaluator.ProcessQuery(ctx, fqdn, clientIP, "dns_udp")
	isBlocked := verdict.Action.IsBlocking()

	if isBlocked {
		log.Printf("🛑 [EGRESS BLOCK] FQDN=%s | Client=%s | Verdict=%s (%s) | %.2fms",
			fqdn, clientIP, verdict.Action, verdict.ThreatType, verdict.LatencyMs)
		appendSinkholeAnswer(resp, q)
		_ = w.WriteMsg(resp)
		return
	}

	// Requête autorisée (ALLOW ou BYPASS) : résolution DNS amont réelle
	var resolvedIPs []net.IP
	var ttl uint32 = 60
	var rcode int = mdns.RcodeSuccess
	var err error

	if h.resolver != nil && (q.Qtype == mdns.TypeA || q.Qtype == mdns.TypeAAAA) {
		resolvedIPs, ttl, rcode, err = h.resolver.Resolve(ctx, fqdn, q.Qtype)
	}

	if err == nil && len(resolvedIPs) > 0 {
		h.evaluator.AuthorizeResolvedIPs(fqdn, resolvedIPs, time.Duration(ttl)*time.Second)
		for _, ip := range resolvedIPs {
			appendIPAnswer(resp, q, ip, ttl)
		}
		log.Printf("✅ [EGRESS ALLOW] FQDN=%s | Client=%s | IPs=%v | TTL=%ds | %.2fms",
			fqdn, clientIP, resolvedIPs, ttl, verdict.LatencyMs)
		_ = w.WriteMsg(resp)
		return
	}

	// En mode BYPASS (bouclier désactivé pour démo pentest sur domaine C2 fictif),
	// retourner une IP de démonstration si le domaine fictif n'existe pas sur Internet.
	if verdict.Action == domain.ActionBypass && q.Qtype == mdns.TypeA {
		fallbackIP := net.ParseIP(demoBypassFallbackIP)
		h.evaluator.AuthorizeResolvedIPs(fqdn, []net.IP{fallbackIP}, 60*time.Second)
		appendIPAnswer(resp, q, fallbackIP, 60)
		log.Printf("⚠️ [EGRESS BYPASS] FQDN=%s | Client=%s | DemoFallback=%s | %.2fms",
			fqdn, clientIP, demoBypassFallbackIP, verdict.LatencyMs)
		_ = w.WriteMsg(resp)
		return
	}

	if err != nil {
		resp.SetRcode(r, mdns.RcodeServerFailure)
	} else {
		resp.SetRcode(r, rcode)
	}
	_ = w.WriteMsg(resp)
}

// NewUDPServer configure un serveur UDP DNS écoutant sur le port spécifié.
func NewUDPServer(port int, handler mdns.Handler) *mdns.Server {
	return &mdns.Server{
		Addr:    fmt.Sprintf(":%d", port),
		Net:     "udp",
		Handler: handler,
	}
}

// QuerySingleA envoie une requête DNS A UDP locale et retourne la première IP IPv4 répondue
// (utilisé par le mode CLI --dns-query pour le banc d'essai sans dépendre de Node.js ou dig).
func QuerySingleA(addr, fqdn string) (string, error) {
	msg := new(mdns.Msg)
	msg.SetQuestion(mdns.Fqdn(fqdn), mdns.TypeA)
	msg.RecursionDesired = true

	client := &mdns.Client{Net: "udp", Timeout: 2 * time.Second}
	resp, _, err := client.Exchange(msg, addr)
	if err != nil {
		return "", err
	}
	for _, ans := range resp.Answer {
		if aRec, ok := ans.(*mdns.A); ok && aRec.A != nil {
			return aRec.A.String(), nil
		}
	}
	return "", fmt.Errorf("no A record returned (rcode=%s)", mdns.RcodeToString[resp.Rcode])
}

func appendSinkholeAnswer(resp *mdns.Msg, q mdns.Question) {
	if q.Qtype == mdns.TypeAAAA {
		resp.Answer = append(resp.Answer, &mdns.AAAA{
			Hdr:  mdns.RR_Header{Name: q.Name, Rrtype: mdns.TypeAAAA, Class: mdns.ClassINET, Ttl: 60},
			AAAA: net.IPv6zero,
		})
		return
	}
	resp.Answer = append(resp.Answer, &mdns.A{
		Hdr: mdns.RR_Header{Name: q.Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60},
		A:   net.IPv4zero,
	})
}

func appendIPAnswer(resp *mdns.Msg, q mdns.Question, ip net.IP, ttl uint32) {
	if ip4 := ip.To4(); ip4 != nil && q.Qtype == mdns.TypeA {
		resp.Answer = append(resp.Answer, &mdns.A{
			Hdr: mdns.RR_Header{Name: q.Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: ttl},
			A:   ip4,
		})
		return
	}
	if q.Qtype == mdns.TypeAAAA {
		resp.Answer = append(resp.Answer, &mdns.AAAA{
			Hdr:  mdns.RR_Header{Name: q.Name, Rrtype: mdns.TypeAAAA, Class: mdns.ClassINET, Ttl: ttl},
			AAAA: ip,
		})
	}
}

func extractRemoteIP(addr net.Addr) string {
	if addr == nil {
		return "127.0.0.1"
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		host = addr.String()
	}
	host = strings.TrimPrefix(host, "::ffff:")
	if host == "::1" || host == "" {
		return "127.0.0.1"
	}
	return host
}
