package engine

import (
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/aivo-labs/aegis/egress-gateway/internal/domain"
)

// AllowlistStore définit le registre DNS-to-IP utilisé pour bloquer les connexions TCP
// directes vers une IP littérale n'ayant pas fait l'objet d'une résolution DNS validée.
type AllowlistStore interface {
	AuthorizeResolvedIP(ip string, fqdn string, ttl time.Duration)
	VerifyOutboundIP(targetIP string) domain.IPVerificationResult
	PurgeExpired() int
	Size() int
	Clear()
}

type authorizedIPEntry struct {
	ip        string
	fqdn      string
	expiresAt time.Time
}

// DnsToIpAllowlist est une implémentation thread-safe en mémoire de AllowlistStore.
type DnsToIpAllowlist struct {
	mu         sync.RWMutex
	entries    map[string]authorizedIPEntry
	defaultTTL time.Duration
	nowFunc    func() time.Time
}

// NewDnsToIpAllowlist crée un registre avec un TTL par défaut (60s si <= 0).
func NewDnsToIpAllowlist(defaultTTL time.Duration) *DnsToIpAllowlist {
	if defaultTTL <= 0 {
		defaultTTL = 60 * time.Second
	}
	return &DnsToIpAllowlist{
		entries:    make(map[string]authorizedIPEntry),
		defaultTTL: defaultTTL,
		nowFunc:    time.Now,
	}
}

// ExtractPureIP extrait l'adresse IP nue depuis une cible (URL, host:port, [ipv6]:port).
func ExtractPureIP(target string) string {
	cleaned := strings.TrimSpace(target)
	lower := strings.ToLower(cleaned)
	if strings.HasPrefix(lower, "http://") {
		cleaned = cleaned[7:]
	} else if strings.HasPrefix(lower, "https://") {
		cleaned = cleaned[8:]
	}
	if slashIdx := strings.IndexByte(cleaned, '/'); slashIdx != -1 {
		cleaned = cleaned[:slashIdx]
	}

	if host, _, err := net.SplitHostPort(cleaned); err == nil {
		return strings.Trim(host, "[]")
	}
	return strings.Trim(cleaned, "[]")
}

// IsLiteralIPAddress détermine si la cible est une adresse IPv4 ou IPv6 littérale.
func IsLiteralIPAddress(target string) bool {
	if strings.TrimSpace(target) == "" {
		return false
	}
	pure := ExtractPureIP(target)
	return net.ParseIP(pure) != nil
}

// IsPrivateOrLoopbackIP identifie les adresses RFC1918, loopback, link-local et ULA internes.
func IsPrivateOrLoopbackIP(ip string) bool {
	pure := ExtractPureIP(ip)
	if pure == "localhost" || pure == "0.0.0.0" || pure == "::" {
		return true
	}
	parsed := net.ParseIP(pure)
	if parsed == nil {
		return false
	}
	return parsed.IsLoopback() || parsed.IsPrivate() || parsed.IsLinkLocalUnicast() || parsed.IsUnspecified()
}

// AuthorizeResolvedIP enregistre une IP publique résolue légitimement par le Sinkhole (:5053).
func (a *DnsToIpAllowlist) AuthorizeResolvedIP(ip string, fqdn string, ttl time.Duration) {
	pureIP := ExtractPureIP(ip)
	if pureIP == "" || pureIP == "0.0.0.0" || pureIP == "::" {
		return
	}
	if ttl <= 0 {
		ttl = a.defaultTTL
	}

	a.mu.Lock()
	a.entries[pureIP] = authorizedIPEntry{
		ip:        pureIP,
		fqdn:      strings.TrimSuffix(strings.ToLower(strings.TrimSpace(fqdn)), "."),
		expiresAt: a.nowFunc().Add(ttl),
	}
	a.mu.Unlock()
}

// VerifyOutboundIP vérifie si une connexion sortante vers une IP littérale est autorisée.
func (a *DnsToIpAllowlist) VerifyOutboundIP(targetIP string) domain.IPVerificationResult {
	pureIP := ExtractPureIP(targetIP)

	if IsPrivateOrLoopbackIP(pureIP) {
		return domain.IPVerificationResult{
			Allowed:    true,
			IP:         pureIP,
			FQDN:       "internal.aegis.local",
			ThreatType: "CLEAN_INTERNAL_EGRESS",
			Reason:     "Communication réseau interne RFC1918 / Loopback autorisée",
		}
	}

	now := a.nowFunc()
	a.mu.RLock()
	entry, exists := a.entries[pureIP]
	a.mu.RUnlock()

	if exists && entry.expiresAt.After(now) {
		return domain.IPVerificationResult{
			Allowed:    true,
			IP:         pureIP,
			FQDN:       entry.fqdn,
			ThreatType: "CLEAN_EGRESS_DNS_VERIFIED",
			Reason:     fmt.Sprintf("IP publique pré-autorisée via résolution DNS Sinkhole (%s, TTL actif)", entry.fqdn),
		}
	}

	if exists {
		a.mu.Lock()
		if cur, ok := a.entries[pureIP]; ok && !cur.expiresAt.After(now) {
			delete(a.entries, pureIP)
		}
		a.mu.Unlock()
	}

	return domain.IPVerificationResult{
		Allowed:    false,
		IP:         pureIP,
		ThreatType: "DIRECT_IP_REVERSE_SHELL_BLOCKED",
		Reason:     fmt.Sprintf("Tentative de connexion TCP sortante directe vers l'IP littérale %s sans résolution DNS préalable sur :5053 (Verrou P0 Anti-Reverse Shell)", pureIP),
	}
}

// PurgeExpired supprime les entrées dont le TTL a expiré.
func (a *DnsToIpAllowlist) PurgeExpired() int {
	now := a.nowFunc()
	purged := 0
	a.mu.Lock()
	for ip, entry := range a.entries {
		if !entry.expiresAt.After(now) {
			delete(a.entries, ip)
			purged++
		}
	}
	a.mu.Unlock()
	return purged
}

// Size retourne le nombre d'entrées actives dans l'allowlist.
func (a *DnsToIpAllowlist) Size() int {
	a.PurgeExpired()
	a.mu.RLock()
	n := len(a.entries)
	a.mu.RUnlock()
	return n
}

// Clear vide l'intégralité du registre.
func (a *DnsToIpAllowlist) Clear() {
	a.mu.Lock()
	clear(a.entries)
	a.mu.Unlock()
}
