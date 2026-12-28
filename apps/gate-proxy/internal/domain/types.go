package domain

import (
	"net/http"
	"sync"
)

// ThreatSeverity représente le niveau de criticité d'un verdict WAF.
type ThreatSeverity string

const (
	SeverityLow       ThreatSeverity = "LOW"
	SeverityMedium    ThreatSeverity = "MEDIUM"
	SeverityHigh      ThreatSeverity = "HIGH"
	SeverityCritical  ThreatSeverity = "CRITICAL"
	SeverityCompliant ThreatSeverity = "COMPLIANT"
)

// WafDecision représente la décision de filtrage appliquée à la requête.
type WafDecision string

const (
	DecisionBlock  WafDecision = "BLOCK"
	DecisionAllow  WafDecision = "ALLOW"
	DecisionBypass WafDecision = "BYPASS"
)

// InspectionContext transporte la requête normalisée dans le pipeline d'inspection.
type InspectionContext struct {
	URL        string
	Method     string
	Host       string
	Headers    http.Header
	RawBody    string
	ByteLength int
	ClientIP   string
}

// WafVerdict représente le résultat final retourné par le moteur WAF + Anti-Artex.
type WafVerdict struct {
	Blocked     bool           `json:"blocked"`
	HTTPStatus  int            `json:"http_status"`
	Decision    WafDecision    `json:"decision"`
	ThreatType  string         `json:"threat_type"`
	Severity    ThreatSeverity `json:"severity"`
	RiskScore   int            `json:"risk_score"`
	Entropy     float64        `json:"entropy"`
	Pattern     string         `json:"pattern"`
	RuleEngine  string         `json:"rule_engine,omitempty"`
	CorazaRule  int            `json:"coraza_rule_id,omitempty"`
}

// IngressTelemetryPayload correspond au contrat d'ingestion du Backend Go (/api/v1/gate/telemetry/ingress).
type IngressTelemetryPayload struct {
	TenantID           string         `json:"tenant_id"`
	ClientIP           string         `json:"client_ip"`
	UserAgent          string         `json:"user_agent"`
	HTTPMethod         string         `json:"http_method"`
	RequestURI         string         `json:"request_uri"`
	Decision           string         `json:"decision"`
	HTTPStatusReturned int            `json:"http_status_returned"`
	LatencyMs          float64        `json:"latency_ms"`
	ThreatType         string         `json:"threat_type,omitempty"`
	Severity           string         `json:"severity,omitempty"`
	RiskScore          int            `json:"risk_score,omitempty"`
	Entropy            float64        `json:"entropy,omitempty"`
	MatchedPattern     string         `json:"matched_pattern,omitempty"`
	Metadata           map[string]any `json:"metadata,omitempty"`
}

// GateState encapsule l'état dynamique du bouclier de façon thread-safe.
type GateState struct {
	mu                    sync.RWMutex
	protectionEnabled     bool
	maxPayloadBytes       int
	stealthBlockMode      bool
	tarpitEnabled         bool
	tarpitMaxMs           int
	canaryHoneypotEnabled bool
}

// GateStateSnapshot est une vue immuable de GateState.
type GateStateSnapshot struct {
	ProtectionEnabled     bool
	MaxPayloadBytes       int
	StealthBlockMode      bool
	TarpitEnabled         bool
	TarpitMaxMs           int
	CanaryHoneypotEnabled bool
}

// NewGateState initialise un état dynamique sécurisé.
func NewGateState(protectionEnabled bool, maxPayloadBytes int, stealth, tarpit, canary bool) *GateState {
	if maxPayloadBytes < 1024 {
		maxPayloadBytes = 32768
	}
	return &GateState{
		protectionEnabled:     protectionEnabled,
		maxPayloadBytes:       maxPayloadBytes,
		stealthBlockMode:      stealth,
		tarpitEnabled:         tarpit,
		tarpitMaxMs:           0,
		canaryHoneypotEnabled: canary,
	}
}

func (s *GateState) Snapshot() GateStateSnapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return GateStateSnapshot{
		ProtectionEnabled:     s.protectionEnabled,
		MaxPayloadBytes:       s.maxPayloadBytes,
		StealthBlockMode:      s.stealthBlockMode,
		TarpitEnabled:         s.tarpitEnabled,
		TarpitMaxMs:           s.tarpitMaxMs,
		CanaryHoneypotEnabled: s.canaryHoneypotEnabled,
	}
}

func (s *GateState) ProtectionEnabled() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.protectionEnabled
}

func (s *GateState) SetProtectionEnabled(v bool) {
	s.mu.Lock()
	s.protectionEnabled = v
	s.mu.Unlock()
}

func (s *GateState) MaxPayloadBytes() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.maxPayloadBytes
}

func (s *GateState) SetMaxPayloadBytes(v int) {
	if v < 256 {
		return
	}
	s.mu.Lock()
	s.maxPayloadBytes = v
	s.mu.Unlock()
}

func (s *GateState) SetStealthBlockMode(v bool) {
	s.mu.Lock()
	s.stealthBlockMode = v
	s.mu.Unlock()
}

func (s *GateState) SetTarpitEnabled(v bool) {
	s.mu.Lock()
	s.tarpitEnabled = v
	s.mu.Unlock()
}

func (s *GateState) SetTarpitMaxMs(v int) {
	s.mu.Lock()
	s.tarpitMaxMs = v
	s.mu.Unlock()
}

func (s *GateState) SetCanaryHoneypotEnabled(v bool) {
	s.mu.Lock()
	s.canaryHoneypotEnabled = v
	s.mu.Unlock()
}
