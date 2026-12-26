package cti

import (
	"regexp"
	"sort"
	"strings"
	"sync"

	"github.com/aivo-labs/aegis/egress-gateway/internal/domain"
)

// DefaultCrowdSecBlocklist contient les domaines C2 connus par défaut (parité CrowdSec / CERT-FR).
var DefaultCrowdSecBlocklist = []string{
	"c2-beacon.random-domain.top",
	"malware-exfil.badsite.xyz",
	"ransomware-key-exchange.cc",
	"phishing-verify-account.click",
	"revshell-callback.darknet-c2.top",
	"cobaltstrike-beacon.evil-infra.ru",
	"xmrig-pool.crypto-drain.xyz",
	"exfil-tunnel.shadow-drop.cc",
}

// OastCallbackSuffixes regroupe les infrastructures OAST (Interactsh, Burp Collaborator, etc.)
// utilisées pour valider des vulnérabilités aveugles (Blind SSRF, Blind RCE, Blind XXE).
var OastCallbackSuffixes = []string{
	"interact.sh",
	"interactsh.com",
	"oast.pro",
	"oast.live",
	"oast.site",
	"oast.online",
	"oast.fun",
	"oast.me",
	"burpcollaborator.net",
	"oastify.com",
	"canarytokens.com",
	"webhook.site",
	"requestbin.com",
	"requestbin.net",
	"pipedream.net",
	"beeceptor.com",
	"hookbin.com",
	"dnslog.cn",
	"ceye.io",
}

// LotcExfilSuffixes regroupe les relais « Living-off-the-Trusted-Cloud » détournés pour l'exfiltration.
var LotcExfilSuffixes = []string{
	"ngrok-free.app",
	"ngrok.io",
	"ngrok.app",
	"trycloudflare.com",
	"loca.lt",
	"serveo.net",
	"localhost.run",
	"transfer.sh",
	"temp.sh",
	"0x0.st",
	"file.io",
}

// EgressExfilRegex détecte les signatures de callbacks reverse-shell et tunnels DNS/C2.
var EgressExfilRegex = regexp.MustCompile(`(?i)(?:revshell|reverse-shell|c2-beacon|malware-exfil|ransomware|cobaltstrike|xmrig|meterpreter|shell-callback|dnscat|iodine|exfiltrat)`)

// Blocklist définit le contrat CTI / OAST / LOTC consommé par le moteur Egress.
type Blocklist interface {
	IsBlocked(fqdn string) bool
	MatchesExfilPattern(fqdn string) bool
	MatchOastOrLotc(fqdn string) domain.OastLotcMatch
	AddDomain(fqdn string)
	RemoveDomain(fqdn string)
	AllDomains() []string
}

// Manager implémente Blocklist de façon thread-safe en mémoire.
type Manager struct {
	mu      sync.RWMutex
	domains map[string]struct{}
}

// NewManager initialise un gestionnaire CTI avec une liste initiale (DefaultCrowdSecBlocklist si nil).
func NewManager(initialDomains []string) *Manager {
	if initialDomains == nil {
		initialDomains = DefaultCrowdSecBlocklist
	}
	set := make(map[string]struct{}, len(initialDomains))
	for _, d := range initialDomains {
		clean := normalizeDomain(d)
		if clean != "" {
			set[clean] = struct{}{}
		}
	}
	return &Manager{domains: set}
}

func normalizeDomain(d string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(d)), ".")
}

// MatchOastOrLotc vérifie si le FQDN correspond à un serveur OAST ou un tunnel LOTC.
func (m *Manager) MatchOastOrLotc(fqdn string) domain.OastLotcMatch {
	clean := normalizeDomain(fqdn)
	if clean == "" {
		return domain.OastLotcMatch{Matched: false}
	}

	for _, suffix := range OastCallbackSuffixes {
		if clean == suffix || strings.HasSuffix(clean, "."+suffix) {
			return domain.OastLotcMatch{
				Matched:       true,
				Category:      "OAST_BLIND_CALLBACK",
				MatchedSuffix: suffix,
			}
		}
	}

	for _, suffix := range LotcExfilSuffixes {
		if clean == suffix || strings.HasSuffix(clean, "."+suffix) {
			return domain.OastLotcMatch{
				Matched:       true,
				Category:      "LOTC_EXFIL_TUNNEL",
				MatchedSuffix: suffix,
			}
		}
	}

	return domain.OastLotcMatch{Matched: false}
}

// IsBlocked retourne true si le domaine figure dans la blocklist CTI ou dans les relais OAST/LOTC.
func (m *Manager) IsBlocked(fqdn string) bool {
	clean := normalizeDomain(fqdn)
	if clean == "" {
		return false
	}

	m.mu.RLock()
	_, ok := m.domains[clean]
	m.mu.RUnlock()
	if ok {
		return true
	}

	return m.MatchOastOrLotc(clean).Matched
}

// MatchesExfilPattern teste les signatures regex de reverse-shell et d'exfiltration C2.
func (m *Manager) MatchesExfilPattern(fqdn string) bool {
	return EgressExfilRegex.MatchString(fqdn)
}

// AddDomain ajoute dynamiquement un domaine à la blocklist CTI.
func (m *Manager) AddDomain(fqdn string) {
	clean := normalizeDomain(fqdn)
	if clean == "" {
		return
	}
	m.mu.Lock()
	m.domains[clean] = struct{}{}
	m.mu.Unlock()
}

// RemoveDomain retire un domaine de la blocklist CTI.
func (m *Manager) RemoveDomain(fqdn string) {
	clean := normalizeDomain(fqdn)
	if clean == "" {
		return
	}
	m.mu.Lock()
	delete(m.domains, clean)
	m.mu.Unlock()
}

// AllDomains retourne la liste triée des domaines de la blocklist CTI.
func (m *Manager) AllDomains() []string {
	m.mu.RLock()
	out := make([]string, 0, len(m.domains))
	for d := range m.domains {
		out = append(out, d)
	}
	m.mu.RUnlock()
	sort.Strings(out)
	return out
}
