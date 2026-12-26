package dns

import (
	"context"
	"fmt"
	"net"
	"time"

	mdns "github.com/miekg/dns"
)

// UpstreamResolver définit l'interface de résolution DNS vers les serveurs amont (1.1.1.1, 9.9.9.9, etc.).
type UpstreamResolver interface {
	Resolve(ctx context.Context, fqdn string, qtype uint16) ([]net.IP, uint32, int, error)
}

// UDPUpstreamResolver effectue des requêtes DNS réelles via github.com/miekg/dns avec bascule automatique.
type UDPUpstreamResolver struct {
	servers []string
	client  *mdns.Client
}

// NewUDPUpstreamResolver crée un résolveur DNS amont multi-serveurs.
func NewUDPUpstreamResolver(servers []string) *UDPUpstreamResolver {
	if len(servers) == 0 {
		servers = []string{"1.1.1.1:53", "9.9.9.9:53"}
	}
	return &UDPUpstreamResolver{
		servers: servers,
		client: &mdns.Client{
			Net:     "udp",
			Timeout: 1500 * time.Millisecond,
		},
	}
}

// Resolve interroge les serveurs DNS amont dans l'ordre et retourne les adresses IP, le TTL minimal et le Rcode.
func (r *UDPUpstreamResolver) Resolve(ctx context.Context, fqdn string, qtype uint16) ([]net.IP, uint32, int, error) {
	msg := new(mdns.Msg)
	msg.SetQuestion(mdns.Fqdn(fqdn), qtype)
	msg.RecursionDesired = true

	var lastErr error
	for _, server := range r.servers {
		resp, _, err := r.client.ExchangeContext(ctx, msg, server)
		if err != nil {
			lastErr = err
			continue
		}
		if resp == nil {
			lastErr = fmt.Errorf("empty DNS response from %s", server)
			continue
		}

		var ips []net.IP
		var minTTL uint32 = 60
		ttlFound := false

		for _, ans := range resp.Answer {
			switch rr := ans.(type) {
			case *mdns.A:
				if qtype == mdns.TypeA && rr.A != nil {
					ips = append(ips, rr.A)
					if !ttlFound || rr.Hdr.Ttl < minTTL {
						minTTL = rr.Hdr.Ttl
						ttlFound = true
					}
				}
			case *mdns.AAAA:
				if qtype == mdns.TypeAAAA && rr.AAAA != nil {
					ips = append(ips, rr.AAAA)
					if !ttlFound || rr.Hdr.Ttl < minTTL {
						minTTL = rr.Hdr.Ttl
						ttlFound = true
					}
				}
			}
		}

		if minTTL < 30 {
			minTTL = 30
		}
		if minTTL > 300 {
			minTTL = 300
		}

		return ips, minTTL, resp.Rcode, nil
	}

	if lastErr == nil {
		lastErr = fmt.Errorf("no upstream DNS servers configured")
	}
	return nil, 60, mdns.RcodeServerFailure, lastErr
}
