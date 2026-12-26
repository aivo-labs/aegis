package domain

// Action représente la décision prise par la passerelle Egress.
type Action string

const (
	ActionBlock      Action = "BLOCK"
	ActionAllow      Action = "ALLOW"
	ActionQuarantine Action = "QUARANTINE"
	ActionBypass     Action = "BYPASS"
)

// IsBlocking indique si l'action doit déclencher le sinkhole ou le blocage TCP.
func (a Action) IsBlocking() bool {
	return a == ActionBlock || a == ActionQuarantine
}

// StateVector décrit les caractéristiques extraites d'une requête sortante pour System One.
type StateVector struct {
	FQDN            string  `json:"fqdn"`
	DomainEntropy   float64 `json:"domain_entropy,omitempty"`
	Entropy         float64 `json:"entropy,omitempty"`
	IsCrowdSecMatch *bool   `json:"isCrowdSecMatch,omitempty"`
	ClientIP        string  `json:"client_ip,omitempty"`
	ProtocolContext string  `json:"protocol_context,omitempty"`
}

// Decision représente le verdict retourné par le moteur d'évaluation System One.
type Decision struct {
	Action     Action  `json:"action"`
	Confidence float64 `json:"confidence"`
	ThreatType string  `json:"threat_type"`
	RiskScore  int     `json:"risk_score"`
	LatencyMs  float64 `json:"latency_ms"`
	Engine     string  `json:"engine"`
	Reasoning  string  `json:"reasoning,omitempty"`
}

// Verdict étend Decision avec l'état courant du bouclier de protection et les IPs résolues éventuelles.
type Verdict struct {
	Decision
	ProtectionEnabled bool     `json:"protection_enabled"`
	ResolvedIPs       []string `json:"resolved_ips,omitempty"`
}

// TelemetryPayload correspond au contrat JSON attendu par le Backend Go (/api/v1/gate/telemetry/egress).
type TelemetryPayload struct {
	TenantID      string         `json:"tenant_id"`
	ClientIP      string         `json:"client_ip"`
	FQDN          string         `json:"fqdn"`
	DomainEntropy float64        `json:"domain_entropy"`
	Action        string         `json:"action"`
	ThreatType    string         `json:"threat_type"`
	Confidence    float64        `json:"confidence"`
	LatencyMs     float64        `json:"latency_ms"`
	Metadata      map[string]any `json:"metadata,omitempty"`
}

// OastLotcMatch décrit une correspondance sur un relais OAST (Blind SSRF/RCE) ou tunnel LOTC.
type OastLotcMatch struct {
	Matched       bool
	Category      string // "OAST_BLIND_CALLBACK" ou "LOTC_EXFIL_TUNNEL"
	MatchedSuffix string
}

// IPVerificationResult représente le résultat d'une vérification DNS-to-IP Allowlist.
type IPVerificationResult struct {
	Allowed    bool   `json:"allowed"`
	IP         string `json:"ip"`
	FQDN       string `json:"fqdn,omitempty"`
	ThreatType string `json:"threat_type"`
	Reason     string `json:"reason"`
}
