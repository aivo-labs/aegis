package engine

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/aivo-labs/aegis/egress-gateway/internal/cti"
	"github.com/aivo-labs/aegis/egress-gateway/internal/domain"
	"github.com/aivo-labs/aegis/egress-gateway/internal/telemetry"
)

// Evaluator définit l'interface métier principale consommée par les serveurs UDP DNS et HTTP TCP.
type Evaluator interface {
	ProcessQuery(ctx context.Context, fqdn, clientIP, protocolContext string) domain.Verdict
	VerifyIPConnection(ctx context.Context, targetIP, clientIP string, destPort int) domain.Verdict
	AuthorizeResolvedIPs(fqdn string, ips []net.IP, ttl time.Duration)
	Allowlist() AllowlistStore
	IsProtectionEnabled() bool
	SetProtectionEnabled(enabled bool)
}

// EgressEvaluator orchestre l'évaluation CTI/System One, l'allowlist DNS-to-IP et la télémétrie.
type EgressEvaluator struct {
	systemOne         SystemOneClient
	telemetryReporter telemetry.Reporter
	ctiManager        cti.Blocklist
	allowlist         AllowlistStore
	tenantID          string
	allowlistTTL      time.Duration
	protectionEnabled atomic.Bool
}

// NewEgressEvaluator construit un évaluateur avec injection de toutes ses dépendances.
func NewEgressEvaluator(
	systemOne SystemOneClient,
	reporter telemetry.Reporter,
	ctiManager cti.Blocklist,
	allowlist AllowlistStore,
	tenantID string,
	protectionEnabled bool,
	allowlistTTL time.Duration,
) *EgressEvaluator {
	if allowlistTTL <= 0 {
		allowlistTTL = 60 * time.Second
	}
	if allowlist == nil {
		allowlist = NewDnsToIpAllowlist(allowlistTTL)
	}
	ev := &EgressEvaluator{
		systemOne:         systemOne,
		telemetryReporter: reporter,
		ctiManager:        ctiManager,
		allowlist:         allowlist,
		tenantID:          tenantID,
		allowlistTTL:      allowlistTTL,
	}
	ev.protectionEnabled.Store(protectionEnabled)
	return ev
}

// IsProtectionEnabled retourne l'état actuel du bouclier Egress.
func (e *EgressEvaluator) IsProtectionEnabled() bool {
	return e.protectionEnabled.Load()
}

// SetProtectionEnabled bascule dynamiquement le mode de protection (Sinkhole vs Bypass).
func (e *EgressEvaluator) SetProtectionEnabled(enabled bool) {
	e.protectionEnabled.Store(enabled)
}

// Allowlist retourne le registre DNS-to-IP actif.
func (e *EgressEvaluator) Allowlist() AllowlistStore {
	return e.allowlist
}

// AuthorizeResolvedIPs enregistre toutes les IPs résolues légitimement pour un FQDN.
func (e *EgressEvaluator) AuthorizeResolvedIPs(fqdn string, ips []net.IP, ttl time.Duration) {
	if ttl <= 0 {
		ttl = e.allowlistTTL
	}
	for _, ip := range ips {
		if ip != nil {
			e.allowlist.AuthorizeResolvedIP(ip.String(), fqdn, ttl)
		}
	}
}

// VerifyIPConnection applique le Verrou P0 DNS-to-IP sur une connexion TCP vers une IP littérale.
func (e *EgressEvaluator) VerifyIPConnection(ctx context.Context, targetIP, clientIP string, destPort int) domain.Verdict {
	if clientIP == "" {
		clientIP = "127.0.0.1"
	}
	if destPort <= 0 {
		destPort = 443
	}

	start := time.Now()
	check := e.allowlist.VerifyOutboundIP(targetIP)
	latencyMs := elapsedMs(start, 0.05)
	wouldBlock := !check.Allowed
	protEnabled := e.protectionEnabled.Load()

	effectiveAction := domain.ActionAllow
	if wouldBlock {
		if protEnabled {
			effectiveAction = domain.ActionBlock
		} else {
			effectiveAction = domain.ActionBypass
		}
	}

	effectiveThreat := check.ThreatType
	if !protEnabled && wouldBlock {
		effectiveThreat = check.ThreatType + " [EXFILTRÉ]"
	}

	effectiveEngine := "Aegis Egress P0 Confinement (DNS-Verified)"
	if wouldBlock {
		if protEnabled {
			effectiveEngine = "Aegis Egress P0 Confinement (DNS-to-IP Allowlist + cgroup/connect4)"
		} else {
			effectiveEngine = "⚠️ Egress Désactivé (Fuite Reverse Shell IP Brute)"
		}
	}

	targetLabel := fmt.Sprintf("%s:%d", check.IP, destPort)
	fqdnLabel := targetLabel
	if check.FQDN != "" {
		fqdnLabel = fmt.Sprintf("%s (%s)", check.FQDN, targetLabel)
	}

	confidence := 0.05
	riskScore := 5
	entropy := 2.1
	if wouldBlock {
		confidence = 0.99
		riskScore = 99
		entropy = 4.85
	}

	e.reportAsync(domain.TelemetryPayload{
		TenantID:      e.tenantID,
		ClientIP:      clientIP,
		FQDN:          fqdnLabel,
		DomainEntropy: entropy,
		Action:        string(effectiveAction),
		ThreatType:    effectiveThreat,
		Confidence:    confidence,
		LatencyMs:     latencyMs,
		Metadata: map[string]any{
			"engine":             effectiveEngine,
			"risk_score":         riskScore,
			"protocol":           "tcp_raw_ip",
			"dest_ip":            check.IP,
			"dest_port":          destPort,
			"reason":             check.Reason,
			"protection_enabled": protEnabled,
		},
	})

	return domain.Verdict{
		Decision: domain.Decision{
			Action:     effectiveAction,
			ThreatType: effectiveThreat,
			Confidence: confidence,
			RiskScore:  riskScore,
			LatencyMs:  latencyMs,
			Engine:     effectiveEngine,
			Reasoning:  check.Reason,
		},
		ProtectionEnabled: protEnabled,
	}
}

// ProcessQuery évalue un FQDN (ou une IP littérale) et émet la télémétrie correspondante.
func (e *EgressEvaluator) ProcessQuery(ctx context.Context, fqdn, clientIP, protocolContext string) domain.Verdict {
	if clientIP == "" {
		clientIP = "127.0.0.1"
	}
	if protocolContext == "" {
		protocolContext = "dns_query"
	}

	cleanFQDN := strings.TrimSuffix(strings.TrimSpace(fqdn), ".")
	if cleanFQDN == "" {
		cleanFQDN = "unknown.local"
	}

	// Verrou n°1 (P0) : Cible IP littérale brute sans résolution DNS
	if IsLiteralIPAddress(cleanFQDN) {
		port := 4444
		if _, pStr, err := net.SplitHostPort(cleanFQDN); err == nil {
			if parsed, convErr := strconv.Atoi(pStr); convErr == nil && parsed > 0 {
				port = parsed
			}
		}
		return e.VerifyIPConnection(ctx, ExtractPureIP(cleanFQDN), clientIP, port)
	}

	entropy := CalculateShannonEntropy(cleanFQDN)
	isCrowdSec := e.ctiManager.IsBlocked(cleanFQDN)

	vec := domain.StateVector{
		FQDN:            cleanFQDN,
		DomainEntropy:   entropy,
		Entropy:         entropy,
		IsCrowdSecMatch: &isCrowdSec,
		ClientIP:        clientIP,
		ProtocolContext: protocolContext,
	}

	decision := e.systemOne.Evaluate(ctx, vec)
	wouldBlock := decision.Action.IsBlocking()
	protEnabled := e.protectionEnabled.Load()

	effectiveAction := decision.Action
	effectiveThreat := decision.ThreatType
	effectiveEngine := decision.Engine

	if !protEnabled && wouldBlock {
		effectiveAction = domain.ActionBypass
		effectiveThreat = decision.ThreatType + " [EXFILTRÉ]"
		effectiveEngine = "⚠️ Egress Désactivé (Fuite C2 / Reverse Shell Actif)"
	}

	e.reportAsync(domain.TelemetryPayload{
		TenantID:      e.tenantID,
		ClientIP:      clientIP,
		FQDN:          cleanFQDN,
		DomainEntropy: entropy,
		Action:        string(effectiveAction),
		ThreatType:    effectiveThreat,
		Confidence:    decision.Confidence,
		LatencyMs:     decision.LatencyMs,
		Metadata: map[string]any{
			"engine":             effectiveEngine,
			"risk_score":         decision.RiskScore,
			"protocol":           protocolContext,
			"protection_enabled": protEnabled,
		},
	})

	return domain.Verdict{
		Decision: domain.Decision{
			Action:     effectiveAction,
			Confidence: decision.Confidence,
			ThreatType: effectiveThreat,
			RiskScore:  decision.RiskScore,
			LatencyMs:  decision.LatencyMs,
			Engine:     effectiveEngine,
			Reasoning:  decision.Reasoning,
		},
		ProtectionEnabled: protEnabled,
	}
}

func (e *EgressEvaluator) reportAsync(payload domain.TelemetryPayload) {
	if e.telemetryReporter == nil {
		return
	}
	go func() {
		e.telemetryReporter.Send(context.Background(), payload)
	}()
}
