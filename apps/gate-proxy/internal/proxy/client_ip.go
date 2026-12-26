package proxy

import (
	"net"
	"net/http"
	"strings"
)

// ClientIPResolver résout l'IP client de droite à gauche dans X-Forwarded-For contre une liste de proxys de confiance.
type ClientIPResolver struct {
	trustedIPs   map[string]struct{}
	trustedCIDRs []*net.IPNet
}

// NewClientIPResolver compile les IPs et CIDRs de proxys de confiance.
func NewClientIPResolver(trustedEntries []string) *ClientIPResolver {
	r := &ClientIPResolver{
		trustedIPs: make(map[string]struct{}),
	}
	for _, raw := range trustedEntries {
		entry := strings.TrimSpace(raw)
		if entry == "" {
			continue
		}
		if strings.Contains(entry, "/") {
			if _, cidr, err := net.ParseCIDR(entry); err == nil {
				r.trustedCIDRs = append(r.trustedCIDRs, cidr)
			}
		} else {
			r.trustedIPs[entry] = struct{}{}
		}
	}
	return r
}

// IsTrustedProxy indique si une adresse IP appartient à un reverse-proxy de confiance (Docker/Traefik/Caddy).
func (c *ClientIPResolver) IsTrustedProxy(ip string) bool {
	clean := strings.TrimPrefix(strings.TrimSpace(ip), "::ffff:")
	if clean == "" {
		return false
	}
	if _, ok := c.trustedIPs[clean]; ok {
		return true
	}
	parsed := net.ParseIP(clean)
	if parsed == nil {
		return false
	}
	if parsed.IsLoopback() || parsed.IsPrivate() || parsed.IsLinkLocalUnicast() {
		return true
	}
	for _, cidr := range c.trustedCIDRs {
		if cidr.Contains(parsed) {
			return true
		}
	}
	return false
}

// Resolve extrait de façon sûre l'IP client (anti-spoofing X-Forwarded-For).
func (c *ClientIPResolver) Resolve(r *http.Request) string {
	remote := r.RemoteAddr
	if host, _, err := net.SplitHostPort(remote); err == nil {
		remote = host
	}
	remote = strings.TrimPrefix(strings.TrimSpace(remote), "::ffff:")
	if remote == "" {
		remote = "127.0.0.1"
	}

	if fwd := r.Header.Get("X-Forwarded-For"); fwd != "" && c.IsTrustedProxy(remote) {
		rawHops := strings.Split(fwd, ",")
		hops := make([]string, 0, len(rawHops))
		for _, h := range rawHops {
			clean := strings.TrimPrefix(strings.TrimSpace(h), "::ffff:")
			if clean != "" {
				hops = append(hops, clean)
			}
		}
		for i := len(hops) - 1; i >= 0; i-- {
			if !c.IsTrustedProxy(hops[i]) {
				return hops[i]
			}
		}
		if len(hops) > 0 {
			return hops[len(hops)-1]
		}
	}

	return remote
}
