package quarantine

import (
	"fmt"
	"math"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// QuarantineEntry décrit une IP mise en quarantaine (manuelle SOC ou Auto-Jail WAF).
type QuarantineEntry struct {
	IP          string `json:"ip"`
	Reason      string `json:"reason"`
	Source      string `json:"source"` // "MANUAL_SOC" | "AUTO_JAIL_WAF"
	RiskScore   int    `json:"riskScore"`
	CreatedAt   int64  `json:"createdAt"`
	ExpiresAt   *int64 `json:"expiresAt"` // nil = permanent
	BlockedHits int    `json:"blockedHits"`
}

// RateLimitResult décrit le verdict du limiteur à fenêtre glissante.
type RateLimitResult struct {
	Limited       bool
	Count         int
	Limit         int
	WindowMs      int64
	RetryAfterSec int
}

// AutoJailResult indique si une IP vient de déclencher la quarantaine automatique.
type AutoJailResult struct {
	AutoJailed    bool
	OffensesCount int
	ExpiresAt     string
	Reason        string
}

// BolaEnumerationResult détecte l'énumération séquentielle d'identifiants (/users/1, /users/2...).
type BolaEnumerationResult struct {
	Enumerated       bool
	DistinctIDsCount int
	Limit            int
	RouteTemplate    string
}

// Manager définit le contrat du gestionnaire de réputation IP & quarantaine.
type Manager interface {
	IsExempt(ip string) bool
	IsBanned(ip string) bool
	Ban(ip string, ttl time.Duration, reason, source string)
	Unban(ip string)
	Clear()
	GetAll() []string
	SetAll(ips []string)
	Size() int
	CheckRateLimit(ip string, now time.Time) RateLimitResult
	RecordOffense(ip string, riskScore int, threatType string, now time.Time) AutoJailResult
	CheckBolaEnumeration(ip, rawURL string, now time.Time) BolaEnumerationResult
	GetOffenseCount(ip string, now time.Time) int
	GetTarpitDelayMs(ip string, now time.Time) int
	GetQuarantineEntries() []QuarantineEntry
}

var (
	dockerBridgeGatewayRegex = regexp.MustCompile(`^172\.(?:1[6-9]|2\d|3[01])\.\d+\.1$`)
	numericIDSegmentRegex    = regexp.MustCompile(`^\d+$`)
	uuidSegmentRegex         = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

type bolaSample struct {
	objectID string
	ts       time.Time
}

// IPReputationManager implémente Manager de façon thread-safe en mémoire.
type IPReputationManager struct {
	mu             sync.Mutex
	exemptIPs      map[string]struct{}
	bannedEntries  map[string]*QuarantineEntry
	rateWindows    map[string][]time.Time
	offenseWindows map[string][]time.Time
	bolaWindows    map[string][]bolaSample

	rateLimitMaxReq    int
	rateLimitWindow    time.Duration
	autoJailThreshold  int
	autoJailWindow     time.Duration
	autoJailDuration   time.Duration
	bolaMaxDistinctIDs int
	bolaWindow         time.Duration
}

// NewIPReputationManager initialise un gestionnaire de réputation avec les seuils Aegis P1/v1.3.
func NewIPReputationManager(extraExemptIPs []string) *IPReputationManager {
	exempt := map[string]struct{}{
		"127.0.0.1": {},
		"::1":       {},
		"localhost": {},
	}
	for _, ip := range extraExemptIPs {
		if clean := strings.TrimSpace(ip); clean != "" {
			exempt[clean] = struct{}{}
		}
	}
	return &IPReputationManager{
		exemptIPs:          exempt,
		bannedEntries:      make(map[string]*QuarantineEntry),
		rateWindows:        make(map[string][]time.Time),
		offenseWindows:     make(map[string][]time.Time),
		bolaWindows:        make(map[string][]bolaSample),
		rateLimitMaxReq:    60,
		rateLimitWindow:    10 * time.Second,
		autoJailThreshold:  3,
		autoJailWindow:     5 * time.Minute,
		autoJailDuration:   15 * time.Minute,
		bolaMaxDistinctIDs: 10,
		bolaWindow:         60 * time.Second,
	}
}

// IsExempt vérifie si une IP est exemptée d'Auto-Jail et de Rate-Limit global.
func (m *IPReputationManager) IsExempt(ip string) bool {
	clean := strings.TrimSpace(ip)
	if clean == "" {
		return true
	}
	if _, ok := m.exemptIPs[clean]; ok {
		return true
	}
	return dockerBridgeGatewayRegex.MatchString(clean)
}

func (m *IPReputationManager) purgeExpiredLocked(nowMs int64) {
	for ip, entry := range m.bannedEntries {
		if entry.ExpiresAt != nil && *entry.ExpiresAt <= nowMs {
			delete(m.bannedEntries, ip)
		}
	}
}

func (m *IPReputationManager) IsBanned(ip string) bool {
	clean := strings.TrimSpace(ip)
	if clean == "" {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	entry, ok := m.bannedEntries[clean]
	if !ok {
		return false
	}
	nowMs := time.Now().UnixMilli()
	if entry.ExpiresAt != nil && *entry.ExpiresAt <= nowMs {
		delete(m.bannedEntries, clean)
		return false
	}
	entry.BlockedHits++
	return true
}

func (m *IPReputationManager) Ban(ip string, ttl time.Duration, reason, source string) {
	clean := strings.TrimSpace(ip)
	if clean == "" {
		return
	}
	if reason == "" {
		reason = "Bannissement SOC / Liste Noire Active"
	}
	if source == "" {
		source = "MANUAL_SOC"
	}
	nowMs := time.Now().UnixMilli()
	riskScore := 95
	if source == "AUTO_JAIL_WAF" {
		riskScore = 98
	}

	var expiresAt *int64
	if ttl > 0 {
		exp := nowMs + ttl.Milliseconds()
		expiresAt = &exp
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	createdAt := nowMs
	blockedHits := 0
	if existing, ok := m.bannedEntries[clean]; ok {
		createdAt = existing.CreatedAt
		blockedHits = existing.BlockedHits
	}
	m.bannedEntries[clean] = &QuarantineEntry{
		IP:          clean,
		Reason:      reason,
		Source:      source,
		RiskScore:   riskScore,
		CreatedAt:   createdAt,
		ExpiresAt:   expiresAt,
		BlockedHits: blockedHits,
	}
}

func (m *IPReputationManager) Unban(ip string) {
	clean := strings.TrimSpace(ip)
	if clean == "" {
		return
	}
	m.mu.Lock()
	delete(m.bannedEntries, clean)
	delete(m.offenseWindows, clean)
	delete(m.rateWindows, clean)
	m.mu.Unlock()
}

func (m *IPReputationManager) Clear() {
	m.mu.Lock()
	clear(m.bannedEntries)
	clear(m.offenseWindows)
	clear(m.rateWindows)
	clear(m.bolaWindows)
	m.mu.Unlock()
}

func (m *IPReputationManager) GetAll() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.purgeExpiredLocked(time.Now().UnixMilli())
	out := make([]string, 0, len(m.bannedEntries))
	for ip := range m.bannedEntries {
		out = append(out, ip)
	}
	sort.Strings(out)
	return out
}

func (m *IPReputationManager) GetQuarantineEntries() []QuarantineEntry {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.purgeExpiredLocked(time.Now().UnixMilli())
	out := make([]QuarantineEntry, 0, len(m.bannedEntries))
	for _, entry := range m.bannedEntries {
		out = append(out, *entry)
	}
	return out
}

func (m *IPReputationManager) SetAll(ips []string) {
	nowMs := time.Now().UnixMilli()
	m.mu.Lock()
	defer m.mu.Unlock()

	preserved := make(map[string]*QuarantineEntry)
	for ip, entry := range m.bannedEntries {
		if entry.Source == "AUTO_JAIL_WAF" && (entry.ExpiresAt == nil || *entry.ExpiresAt > nowMs) {
			preserved[ip] = entry
		}
	}
	clear(m.bannedEntries)
	for ip, entry := range preserved {
		m.bannedEntries[ip] = entry
	}
	for _, rawIP := range ips {
		clean := strings.TrimSpace(rawIP)
		if clean == "" {
			continue
		}
		if _, exists := m.bannedEntries[clean]; !exists {
			m.bannedEntries[clean] = &QuarantineEntry{
				IP:        clean,
				Reason:    "Bannissement SOC persistant",
				Source:    "MANUAL_SOC",
				RiskScore: 95,
				CreatedAt: nowMs,
			}
		}
	}
}

func (m *IPReputationManager) Size() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.purgeExpiredLocked(time.Now().UnixMilli())
	return len(m.bannedEntries)
}

// CheckRateLimit applique la fenêtre glissante (60 req / 10s -> HTTP 429).
func (m *IPReputationManager) CheckRateLimit(ip string, now time.Time) RateLimitResult {
	clean := strings.TrimSpace(ip)
	if clean == "" || m.IsExempt(clean) {
		return RateLimitResult{
			Limited:  false,
			Count:    1,
			Limit:    m.rateLimitMaxReq,
			WindowMs: m.rateLimitWindow.Milliseconds(),
		}
	}

	cutoff := now.Add(-m.rateLimitWindow)
	m.mu.Lock()
	prev := m.rateWindows[clean]
	active := make([]time.Time, 0, len(prev)+1)
	for _, ts := range prev {
		if ts.After(cutoff) {
			active = append(active, ts)
		}
	}
	active = append(active, now)
	m.rateWindows[clean] = active
	m.mu.Unlock()

	limited := len(active) > m.rateLimitMaxReq
	retryAfter := 0
	if limited {
		retryAfter = int(math.Ceil(m.rateLimitWindow.Seconds()))
	}
	return RateLimitResult{
		Limited:       limited,
		Count:         len(active),
		Limit:         m.rateLimitMaxReq,
		WindowMs:      m.rateLimitWindow.Milliseconds(),
		RetryAfterSec: retryAfter,
	}
}

// RecordOffense enregistre une alerte critique (>= 90) et déclenche l'Auto-Jail au bout de 3 infractions en 5 min.
func (m *IPReputationManager) RecordOffense(ip string, riskScore int, threatType string, now time.Time) AutoJailResult {
	clean := strings.TrimSpace(ip)
	if clean == "" || m.IsExempt(clean) || riskScore < 90 {
		return AutoJailResult{}
	}

	cutoff := now.Add(-m.autoJailWindow)
	m.mu.Lock()
	prev := m.offenseWindows[clean]
	active := make([]time.Time, 0, len(prev)+1)
	for _, ts := range prev {
		if ts.After(cutoff) {
			active = append(active, ts)
		}
	}
	active = append(active, now)
	m.offenseWindows[clean] = active
	count := len(active)
	m.mu.Unlock()

	if count >= m.autoJailThreshold {
		reason := fmt.Sprintf("Auto-Jail WAF (15 min) : %d alertes critiques en < 5 min (%s)", count, threatType)
		m.Ban(clean, m.autoJailDuration, reason, "AUTO_JAIL_WAF")
		return AutoJailResult{
			AutoJailed:    true,
			OffensesCount: count,
			ExpiresAt:     now.Add(m.autoJailDuration).UTC().Format(time.RFC3339),
			Reason:        reason,
		}
	}

	return AutoJailResult{OffensesCount: count}
}

// CheckBolaEnumeration détecte l'énumération séquentielle d'IDs sur les routes API REST.
func (m *IPReputationManager) CheckBolaEnumeration(ip, rawURL string, now time.Time) BolaEnumerationResult {
	clean := strings.TrimSpace(ip)
	if clean == "" || m.IsExempt(clean) || rawURL == "" {
		return BolaEnumerationResult{Limit: m.bolaMaxDistinctIDs}
	}

	pathname := strings.SplitN(rawURL, "?", 2)[0]
	if !strings.HasPrefix(pathname, "/api/") {
		return BolaEnumerationResult{Limit: m.bolaMaxDistinctIDs}
	}

	segments := strings.Split(pathname, "/")
	var objectID string
	templateParts := make([]string, len(segments))
	for i, seg := range segments {
		if numericIDSegmentRegex.MatchString(seg) || uuidSegmentRegex.MatchString(seg) {
			objectID = seg
			templateParts[i] = ":id"
		} else {
			templateParts[i] = seg
		}
	}
	if objectID == "" {
		return BolaEnumerationResult{Limit: m.bolaMaxDistinctIDs}
	}

	routeTemplate := strings.Join(templateParts, "/")
	key := clean + "|" + routeTemplate
	cutoff := now.Add(-m.bolaWindow)

	m.mu.Lock()
	prev := m.bolaWindows[key]
	active := make([]bolaSample, 0, len(prev)+1)
	distinct := make(map[string]struct{})
	for _, sample := range prev {
		if sample.ts.After(cutoff) {
			active = append(active, sample)
			distinct[sample.objectID] = struct{}{}
		}
	}
	active = append(active, bolaSample{objectID: objectID, ts: now})
	distinct[objectID] = struct{}{}
	m.bolaWindows[key] = active
	m.mu.Unlock()

	return BolaEnumerationResult{
		Enumerated:       len(distinct) >= m.bolaMaxDistinctIDs,
		DistinctIDsCount: len(distinct),
		Limit:            m.bolaMaxDistinctIDs,
		RouteTemplate:    routeTemplate,
	}
}

func (m *IPReputationManager) GetOffenseCount(ip string, now time.Time) int {
	clean := strings.TrimSpace(ip)
	if clean == "" {
		return 0
	}
	cutoff := now.Add(-m.autoJailWindow)
	m.mu.Lock()
	defer m.mu.Unlock()
	count := 0
	for _, ts := range m.offenseWindows[clean] {
		if ts.After(cutoff) {
			count++
		}
	}
	return count
}

// GetTarpitDelayMs calcule le délai progressif Anti-Artex (500ms -> 1500ms -> 3000ms).
func (m *IPReputationManager) GetTarpitDelayMs(ip string, now time.Time) int {
	clean := strings.TrimSpace(ip)
	if clean == "" || m.IsExempt(clean) {
		return 0
	}
	offenses := m.GetOffenseCount(clean, now)
	switch {
	case offenses >= 3:
		return 3000
	case offenses == 2:
		return 1500
	case offenses == 1:
		return 500
	default:
		return 0
	}
}
