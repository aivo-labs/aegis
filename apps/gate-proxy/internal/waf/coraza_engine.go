package waf

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"

	coreruleset "github.com/corazawaf/coraza-coreruleset/v4"
	"github.com/corazawaf/coraza/v3"
	corazatypes "github.com/corazawaf/coraza/v3/types"
	"github.com/aivo-labs/aegis/gate-proxy/internal/domain"
)

// CorazaEngine encapsule une instance Coraza WAF v3 chargée avec OWASP Core Rule Set v4 en mémoire.
type CorazaEngine struct {
	waf           coraza.WAF
	paranoiaLevel int
}

// NewCorazaEngine compile OWASP CRS v4 en mémoire (via embed FS) avec le niveau de paranoïa demandé (1..4).
func NewCorazaEngine(paranoiaLevel int) (*CorazaEngine, error) {
	if paranoiaLevel < 1 || paranoiaLevel > 4 {
		paranoiaLevel = 1
	}

	directives := fmt.Sprintf(`
Include @coraza.conf-recommended
SecRuleEngine On
SecRequestBodyAccess On
SecRequestBodyLimit 32768
SecRequestBodyInMemoryLimit 32768
SecRequestBodyNoFilesLimit 32768
SecRequestBodyLimitAction ProcessPartial
SecResponseBodyAccess Off
SecAuditEngine Off
SecAction "id:900000,phase:1,pass,t:none,nolog,tag:'OWASP_CRS',ver:'OWASP_CRS/4.14.0',setvar:tx.blocking_paranoia_level=%d"
SecAction "id:900110,phase:1,pass,t:none,nolog,tag:'OWASP_CRS',ver:'OWASP_CRS/4.14.0',setvar:tx.inbound_anomaly_score_threshold=5"
Include @crs-setup.conf.example
Include @owasp_crs/*.conf
`, paranoiaLevel)

	cfg := coraza.NewWAFConfig().
		WithRootFS(coreruleset.FS).
		WithDirectives(directives)

	w, err := coraza.NewWAF(cfg)
	if err != nil {
		return nil, fmt.Errorf("init coraza OWASP CRS v4: %w", err)
	}

	return &CorazaEngine{
		waf:           w,
		paranoiaLevel: paranoiaLevel,
	}, nil
}

// Inspect évalue la requête (URI, en-têtes, corps) à travers OWASP CRS v4 et retourne un WafVerdict si bloquée.
func (c *CorazaEngine) Inspect(ctx domain.InspectionContext, canonicalTarget string, entropy float64) *domain.WafVerdict {
	if c == nil || c.waf == nil {
		return nil
	}

	tx := c.waf.NewTransaction()
	defer func() {
		tx.ProcessLogging()
		_ = tx.Close()
	}()

	clientIP := ctx.ClientIP
	if clientIP == "" {
		clientIP = "127.0.0.1"
	}
	tx.ProcessConnection(clientIP, 0, "127.0.0.1", 8000)

	method := ctx.Method
	if method == "" {
		method = http.MethodGet
	}
	rawURI := ctx.URL
	if rawURI == "" {
		rawURI = "/"
	}
	tx.ProcessURI(rawURI, method, "HTTP/1.1")

	for k, vals := range ctx.Headers {
		for _, v := range vals {
			tx.AddRequestHeader(k, v)
		}
	}
	if ctx.Headers.Get("Host") == "" {
		tx.AddRequestHeader("Host", "aegis.local")
	}

	if it := tx.ProcessRequestHeaders(); it != nil {
		return buildCorazaVerdict(tx, it.RuleID, it.Status, entropy)
	}

	bodyToInspect := ctx.RawBody
	if bodyToInspect == "" && canonicalTarget != "" && canonicalTarget != rawURI {
		bodyToInspect = canonicalTarget
	}
	if len(bodyToInspect) > 0 {
		if it, _, err := tx.WriteRequestBody([]byte(bodyToInspect)); err == nil && it != nil {
			return buildCorazaVerdict(tx, it.RuleID, it.Status, entropy)
		}
	}

	if it, err := tx.ProcessRequestBody(); err == nil && it != nil {
		return buildCorazaVerdict(tx, it.RuleID, it.Status, entropy)
	}

	return nil
}

func buildCorazaVerdict(tx corazatypes.Transaction, interruptionRuleID, status int, entropy float64) *domain.WafVerdict {
	rootRuleID := interruptionRuleID
	rootMsg := ""

	// En CRS v4, la règle 949110 est l'évaluateur de score d'anomalie final :
	// sélectionner la règle d'attaque (Message non vide) ayant le risk_score le plus élevé
	// (ex: RCE 932xxx [99] prioritaire sur OS File Access 930xxx [96] pour "; cat /etc/shadow").
	bestRisk := -1
	for _, mr := range tx.MatchedRules() {
		id := mr.Rule().ID()
		msg := strings.TrimSpace(mr.Message())
		if id >= 913000 && id < 949000 && msg != "" {
			_, _, score := classifyCRSRule(id)
			if score > bestRisk {
				bestRisk = score
				rootRuleID = id
				rootMsg = msg
			}
		}
	}

	if status < 400 {
		status = http.StatusForbidden
	}

	threatType, severity, riskScore := classifyCRSRule(rootRuleID)
	pattern := fmt.Sprintf("OWASP CRS v4 Rule #%d", rootRuleID)
	if rootMsg != "" {
		pattern = fmt.Sprintf("OWASP CRS v4 Rule #%d — %s", rootRuleID, rootMsg)
	}

	return &domain.WafVerdict{
		Blocked:    true,
		HTTPStatus: status,
		Decision:   domain.DecisionBlock,
		ThreatType: threatType,
		Severity:   severity,
		RiskScore:  riskScore,
		Entropy:    entropy,
		Pattern:    pattern,
		RuleEngine: "Coraza WAF v3 (OWASP CRS v4)",
		CorazaRule: rootRuleID,
	}
}

func classifyCRSRule(ruleID int) (string, domain.ThreatSeverity, int) {
	prefix := strconv.Itoa(ruleID)
	if len(prefix) >= 3 {
		switch prefix[:3] {
		case "942":
			return "SQL_INJECTION", domain.SeverityCritical, 98
		case "941":
			return "XSS_ATTEMPT", domain.SeverityHigh, 92
		case "930":
			return "PATH_TRAVERSAL_LFI", domain.SeverityCritical, 96
		case "932":
			return "COMMAND_INJECTION_RCE", domain.SeverityCritical, 99
		case "933":
			return "PHP_INJECTION_RCE", domain.SeverityCritical, 97
		case "934":
			return "NODEJS_GENERIC_INJECTION", domain.SeverityCritical, 96
		case "913":
			return "PENTEST_SCANNER_DETECTED", domain.SeverityHigh, 91
		case "920", "921":
			return "HTTP_PROTOCOL_VIOLATION", domain.SeverityHigh, 90
		}
	}
	return "OWASP_CRS_VIOLATION", domain.SeverityHigh, 92
}
