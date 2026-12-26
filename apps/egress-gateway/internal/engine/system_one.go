package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/aivo-labs/aegis/egress-gateway/internal/cti"
	"github.com/aivo-labs/aegis/egress-gateway/internal/domain"
)

// SystemOneClient définit l'interface d'évaluation d'un vecteur de menace sortant.
type SystemOneClient interface {
	Evaluate(ctx context.Context, vec domain.StateVector) domain.Decision
}

// Client implémente l'évaluation multi-niveaux :
// Level 1A-Bis (OAST/LOTC) -> Level 1A (CTI CrowdSec) -> Level 1B (Exfil/ReverseShell)
// -> Level 2 (API System One / Ollama avec timeout 350ms) -> Fallback heuristique local.
type Client struct {
	apiURL     string
	modelName  string
	apiKey     string
	ctiManager cti.Blocklist
	httpClient *http.Client
}

// NewSystemOneClient crée un nouveau client System One avec un client HTTP à timeout court.
func NewSystemOneClient(apiURL, modelName, apiKey string, ctiManager cti.Blocklist) *Client {
	if modelName == "" {
		modelName = "nimble"
	}
	return &Client{
		apiURL:     strings.TrimSpace(apiURL),
		modelName:  modelName,
		apiKey:     strings.TrimSpace(apiKey),
		ctiManager: ctiManager,
		httpClient: &http.Client{Timeout: 350 * time.Millisecond},
	}
}

// Evaluate exécute le pipeline d'analyse sur un StateVector.
func (c *Client) Evaluate(ctx context.Context, vec domain.StateVector) domain.Decision {
	start := time.Now()
	entropy := vec.DomainEntropy
	if entropy == 0 && vec.Entropy != 0 {
		entropy = vec.Entropy
	}
	if entropy == 0 {
		entropy = CalculateShannonEntropy(vec.FQDN)
	}

	// Level 1A-Bis : Neutralisation OAST & LOTC (< 0.5 ms)
	if match := c.ctiManager.MatchOastOrLotc(vec.FQDN); match.Matched {
		isOast := match.Category == "OAST_BLIND_CALLBACK"
		threatType := "LOTC_TUNNEL_EXFILTRATION_BLOCKED"
		riskScore := 97
		reasoning := fmt.Sprintf("Relais/Tunnel d'exfiltration LOTC intercepté (%s)", match.MatchedSuffix)
		eng := "AEGIS_ANTI_ARTEX_LOTC_GUARD"
		if isOast {
			threatType = "OAST_BLIND_EXPLOIT_CALLBACK_BLOCKED"
			riskScore = 99
			reasoning = fmt.Sprintf("Serveur de callback OAST intercepté (%s) — Neutralisation Blind SSRF/RCE Anti-Artex", match.MatchedSuffix)
			eng = "AEGIS_ANTI_ARTEX_OAST_SINKHOLE"
		}
		return domain.Decision{
			Action:     domain.ActionBlock,
			Confidence: 0.999,
			ThreatType: threatType,
			RiskScore:  riskScore,
			Reasoning:  reasoning,
			LatencyMs:  elapsedMs(start, 0.15),
			Engine:     eng,
		}
	}

	// Level 1A : Match immédiat CTI CrowdSec / CERT-FR (< 1 ms)
	matchedCTI := c.ctiManager.IsBlocked(vec.FQDN)
	if vec.IsCrowdSecMatch != nil {
		matchedCTI = *vec.IsCrowdSecMatch
	}
	if matchedCTI {
		return domain.Decision{
			Action:     domain.ActionBlock,
			Confidence: 0.999,
			ThreatType: "C2_KNOWN_THREAT_CTI",
			RiskScore:  99,
			LatencyMs:  elapsedMs(start, 0.20),
			Engine:     "CROWDSEC_CTI_LEVEL_1",
		}
	}

	// Level 1B : Détection coupe-circuit Reverse Shell / Tunneling C2
	if c.ctiManager.MatchesExfilPattern(vec.FQDN) || vec.ProtocolContext == "reverse_shell_socket" {
		threatType := "C2_CALLBACK_OR_TUNNELING"
		if vec.ProtocolContext == "reverse_shell_socket" {
			threatType = "REVERSE_SHELL_SOCKET_KILLED"
		}
		return domain.Decision{
			Action:     domain.ActionBlock,
			Confidence: 0.995,
			ThreatType: threatType,
			RiskScore:  98,
			LatencyMs:  elapsedMs(start, 0.30),
			Engine:     "AEGIS_EGRESS_KERNEL_GUARD",
		}
	}

	// Level 2 : Appel API System One si configuré et joignable
	if c.apiURL != "" && !strings.Contains(c.apiURL, "mock") {
		if dec, ok := c.queryRemoteSystemOne(ctx, vec, entropy, start); ok {
			return dec
		}
	}

	// Level 2 (Fallback local) : Entropie Shannon & TLD suspects
	return c.evaluateHeuristicFallback(vec.FQDN, entropy, start)
}

func (c *Client) queryRemoteSystemOne(ctx context.Context, vec domain.StateVector, entropy float64, start time.Time) (domain.Decision, bool) {
	reqCtx, cancel := context.WithTimeout(ctx, 350*time.Millisecond)
	defer cancel()

	vec.Entropy = entropy
	payload := map[string]any{
		"model": c.modelName,
		"state": vec,
	}
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return domain.Decision{}, false
	}

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, c.apiURL, bytes.NewReader(bodyBytes))
	if err != nil {
		return domain.Decision{}, false
	}
	req.Header.Set("Content-Type", "application/json")
	if c.apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.apiKey)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return domain.Decision{}, false
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return domain.Decision{}, false
	}

	var parsed struct {
		Action     domain.Action `json:"action"`
		Confidence float64       `json:"confidence"`
		ThreatType string        `json:"threat_type"`
		RiskScore  int           `json:"risk_score"`
		Reasoning  string        `json:"reasoning"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return domain.Decision{}, false
	}
	if parsed.Action == "" {
		return domain.Decision{}, false
	}

	if parsed.Confidence == 0 {
		parsed.Confidence = 0.95
	}
	if parsed.ThreatType == "" {
		parsed.ThreatType = "CLEAN"
	}
	if parsed.RiskScore == 0 {
		parsed.RiskScore = 10
	}
	if parsed.Reasoning == "" {
		parsed.Reasoning = "System One evaluation"
	}

	return domain.Decision{
		Action:     parsed.Action,
		Confidence: parsed.Confidence,
		ThreatType: parsed.ThreatType,
		RiskScore:  parsed.RiskScore,
		Reasoning:  parsed.Reasoning,
		LatencyMs:  elapsedMs(start, 0.40),
		Engine:     "SYSTEMONE_" + strings.ToUpper(c.modelName),
	}, true
}

func (c *Client) evaluateHeuristicFallback(fqdn string, entropy float64, start time.Time) domain.Decision {
	low := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(fqdn)), ".")
	isSuspiciousTLD := strings.HasSuffix(low, ".top") ||
		strings.HasSuffix(low, ".xyz") ||
		strings.HasSuffix(low, ".click") ||
		strings.HasSuffix(low, ".cc") ||
		strings.HasSuffix(low, ".ru") ||
		strings.HasSuffix(low, ".tk")

	isHighEntropy := entropy >= 3.55
	isVeryHighEntropy := entropy >= 3.95

	action := domain.ActionAllow
	threatType := "CLEAN_EGRESS"
	confidence := 0.98
	riskScore := 8

	if (isHighEntropy && isSuspiciousTLD) || isVeryHighEntropy {
		action = domain.ActionBlock
		threatType = "DGA_EXFILTRATION_DETECTED"
		confidence = 0.985
		riskScore = 95
	} else if isHighEntropy || isSuspiciousTLD {
		action = domain.ActionQuarantine
		threatType = "SUSPECTED_ANOMALOUS_EGRESS"
		confidence = 0.84
		riskScore = 72
	}

	return domain.Decision{
		Action:     action,
		Confidence: confidence,
		ThreatType: threatType,
		RiskScore:  riskScore,
		LatencyMs:  elapsedMs(start, 0.40),
		Engine:     "SYSTEMONE_" + strings.ToUpper(c.modelName) + "_LOCAL",
	}
}

func elapsedMs(start time.Time, minMs float64) float64 {
	ms := float64(time.Since(start).Microseconds()) / 1000.0
	if ms < minMs {
		ms = minMs
	}
	return math.Round(ms*100) / 100
}
