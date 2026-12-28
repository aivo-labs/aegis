package waf

import (
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/aivo-labs/aegis/gate-proxy/internal/antiartex"
	"github.com/aivo-labs/aegis/gate-proxy/internal/domain"
	"github.com/aivo-labs/aegis/gate-proxy/internal/quarantine"
)

var staticAssetExtRegex = regexp.MustCompile(`(?i)\.(?:css|js|mjs|svg|png|jpg|jpeg|webp|gif|ico|woff2?|ttf)(?:\?|$)`)

// Inspector définit l'interface métier d'inspection WAF consommée par le serveur HTTP.
type Inspector interface {
	Inspect(ctx domain.InspectionContext) domain.WafVerdict
}

// CompositeInspector orchestre le pipeline ordonné :
// 1. Assets statiques -> 2. Règle 0 (HTTP 413) -> 3. Protocol Hardening (431/Multipart)
// -> 4. IP Blacklist -> 5. Rate-Limit (429) -> 6. BOLA/IDOR -> 7. Anti-Artex -> 8. Coraza OWASP CRS v4 -> 9. Auto-Jail.
type CompositeInspector struct {
	corazaEngine      *CorazaEngine
	ipReputation      quarantine.Manager
	getMaxPayloadSize func() int
	restAPIHosts      map[string]struct{}
}

// NewCompositeInspector assemble le pipeline d'inspection WAF + Anti-Artex + Coraza CRS v4.
func NewCompositeInspector(
	corazaEngine *CorazaEngine,
	ipReputation quarantine.Manager,
	getMaxPayloadSize func() int,
) *CompositeInspector {
	return &CompositeInspector{
		corazaEngine:      corazaEngine,
		ipReputation:      ipReputation,
		getMaxPayloadSize: getMaxPayloadSize,
	}
}

// WithRestAPIHosts configure les hôtes applicatifs REST internes (ex: internal.example.com)
// afin d'éviter les faux positifs BOLA lors de la manipulation intensive d'objets (tâches/projets UUID).
func (p *CompositeInspector) WithRestAPIHosts(hosts []string) *CompositeInspector {
	if len(hosts) == 0 {
		return p
	}
	if p.restAPIHosts == nil {
		p.restAPIHosts = make(map[string]struct{}, len(hosts))
	}
	for _, h := range hosts {
		if norm := normalizeHost(h); norm != "" {
			p.restAPIHosts[norm] = struct{}{}
		}
	}
	return p
}

func (p *CompositeInspector) isRestAPIHost(ctx domain.InspectionContext) bool {
	if len(p.restAPIHosts) == 0 {
		return false
	}
	candidates := []string{
		ctx.Host,
		ctx.Headers.Get("X-Forwarded-Host"),
		ctx.Headers.Get("Host"),
	}
	for _, c := range candidates {
		if norm := normalizeHost(c); norm != "" {
			if _, ok := p.restAPIHosts[norm]; ok {
				return true
			}
		}
	}
	return false
}

func isStaticAsset(rawURL string) bool {
	if rawURL == "" {
		return false
	}
	pathname := strings.SplitN(rawURL, "?", 2)[0]
	if strings.HasPrefix(pathname, "/api/") || strings.HasPrefix(pathname, "/_aegis/") {
		return false
	}
	return strings.HasPrefix(pathname, "/_astro/") || pathname == "/favicon.svg" || staticAssetExtRegex.MatchString(pathname)
}

// Inspect évalue une requête HTTP entrante et retourne un WafVerdict déterministe.
func (p *CompositeInspector) Inspect(ctx domain.InspectionContext) domain.WafVerdict {
	now := time.Now()
	maxPayload := 32768
	if p.getMaxPayloadSize != nil {
		maxPayload = p.getMaxPayloadSize()
	}

	rawSurface := ctx.URL
	if ctx.RawBody != "" {
		rawSurface = rawSurface + " " + ctx.RawBody
	}
	entropy := antiartex.ComputeRequestEntropy(rawSurface)

	// 1. Exemption rapide des assets statiques (hors /api/ et /_aegis/)
	if isStaticAsset(ctx.URL) && ctx.ByteLength <= maxPayload {
		return cleanVerdict(entropy)
	}

	// 2. Règle 0 : Protection volumétrique HTTP 413 (évaluée AVANT la blacklist IP et le WAF)
	if v := antiartex.InspectVolumetricLimit(ctx.ByteLength, maxPayload, entropy); v != nil {
		p.recordOffenseIfApplicable(ctx.ClientIP, *v, now)
		return *v
	}

	// 3. Durcissement protocolaire en-têtes (HTTP 431, Compression Bomb) & Multipart RFC 2046
	if v := antiartex.InspectHeadersHardening(ctx.Headers, entropy); v != nil {
		p.recordOffenseIfApplicable(ctx.ClientIP, *v, now)
		return *v
	}
	if v := antiartex.InspectMultipartHardening(ctx.Headers, ctx.RawBody, entropy); v != nil {
		p.recordOffenseIfApplicable(ctx.ClientIP, *v, now)
		return *v
	}

	// 4. Blacklist IP / Quarantaine active
	if p.ipReputation != nil && p.ipReputation.IsBanned(ctx.ClientIP) {
		return domain.WafVerdict{
			Blocked:    true,
			HTTPStatus: http.StatusForbidden,
			Decision:   domain.DecisionBlock,
			ThreatType: "BANNED_IP_BLACKLIST",
			Severity:   domain.SeverityCritical,
			RiskScore:  100,
			Entropy:    entropy,
			Pattern:    fmt.Sprintf("Adresse IP %s en quarantaine active (Auto-Jail ou Liste Noire SOC)", ctx.ClientIP),
			RuleEngine: "Aegis IP Quarantine",
		}
	}

	// 5. Rate-Limiting volumétrique à fenêtre glissante (60 req / 10s -> HTTP 429)
	if p.ipReputation != nil {
		rl := p.ipReputation.CheckRateLimit(ctx.ClientIP, now)
		if rl.Limited {
			return domain.WafVerdict{
				Blocked:    true,
				HTTPStatus: http.StatusTooManyRequests,
				Decision:   domain.DecisionBlock,
				ThreatType: "RATE_LIMIT_EXCEEDED_429",
				Severity:   domain.SeverityHigh,
				RiskScore:  88,
				Entropy:    entropy,
				Pattern:    fmt.Sprintf("Limite de requêtes dépassée (%d/%d req sur %ds)", rl.Count, rl.Limit, rl.WindowMs/1000),
				RuleEngine: "Aegis Volumetric Rate-Limiter",
			}
		}
	}

	// 6. Détection d'énumération séquentielle BOLA / IDOR (hors hôtes applicatifs REST internes autorisés)
	if p.ipReputation != nil && !p.isRestAPIHost(ctx) {
		bola := p.ipReputation.CheckBolaEnumeration(ctx.ClientIP, ctx.URL, now)
		if bola.Enumerated {
			v := domain.WafVerdict{
				Blocked:    true,
				HTTPStatus: http.StatusForbidden,
				Decision:   domain.DecisionBlock,
				ThreatType: "BOLA_IDOR_ENUMERATION_BLOCKED",
				Severity:   domain.SeverityCritical,
				RiskScore:  95,
				Entropy:    entropy,
				Pattern:    fmt.Sprintf("Énumération séquentielle BOLA/IDOR détectée sur %s (%d IDs distincts >= %d)", bola.RouteTemplate, bola.DistinctIDsCount, bola.Limit),
				RuleEngine: "Aegis Anti-Artex BOLA Shield",
			}
			p.recordOffenseIfApplicable(ctx.ClientIP, v, now)
			return v
		}
	}

	// Canonicalisation multi-passes anti-obfuscation
	canonicalTarget := antiartex.CanonicalizeInput(rawSurface)

	// 7. Couche propriétaire Aegis Anti-Artex (Canary, OAST, API Schema, Mass Assignment, Zero-Day, Scanners IA)
	if v := antiartex.EvaluateAntiArtexRules(ctx, canonicalTarget, entropy); v != nil {
		p.recordOffenseIfApplicable(ctx.ClientIP, *v, now)
		return *v
	}

	// 8. Moteur Coraza WAF embarquant OWASP Core Rule Set v4 (SQLi, XSS, LFI, RCE, Protocol Attack)
	if p.corazaEngine != nil {
		if v := p.corazaEngine.Inspect(ctx, canonicalTarget, entropy); v != nil {
			p.recordOffenseIfApplicable(ctx.ClientIP, *v, now)
			return *v
		}
	}

	return cleanVerdict(entropy)
}

func (p *CompositeInspector) recordOffenseIfApplicable(clientIP string, v domain.WafVerdict, now time.Time) {
	if p.ipReputation != nil && v.RiskScore >= 90 {
		p.ipReputation.RecordOffense(clientIP, v.RiskScore, v.ThreatType, now)
	}
}

func cleanVerdict(entropy float64) domain.WafVerdict {
	return domain.WafVerdict{
		Blocked:    false,
		HTTPStatus: http.StatusOK,
		Decision:   domain.DecisionAllow,
		ThreatType: "CLEAN_TRAFFIC",
		Severity:   domain.SeverityCompliant,
		RiskScore:  5,
		Entropy:    entropy,
		Pattern:    "",
	}
}
