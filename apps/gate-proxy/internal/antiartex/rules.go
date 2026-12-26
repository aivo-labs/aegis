package antiartex

import (
	"fmt"
	"net/http"
	"regexp"
	"strings"

	"github.com/aivo-labs/aegis/gate-proxy/internal/domain"
)

// DecoyCanaryEnvPayload est le fichier .env leurre servi aux bots/agents IA (ARTEX) pour déclencher le Tripwire.
const DecoyCanaryEnvPayload = "# PRODUCTION ENVIRONMENT CONFIGURATION\n" +
	"APP_ENV=production\n" +
	"AEGIS_API_KEY=ak_live_aegis_canary_9f8e7d6c5b4a3210\n" +
	"AWS_SECRET_ACCESS_KEY=AEGIS_CANARY_TRAP_SECRET_KEY_8842\n" +
	"DATABASE_PASSWORD=AEGIS_CANARY_TRAP_DB_PASS_9910"

var (
	canaryTripwireRegex    = regexp.MustCompile(`(?i)(?:AEGIS_CANARY_TRAP_[A-Z0-9_]+|ak_live_aegis_canary_[a-z0-9_]+)`)
	oastInboundRegex       = regexp.MustCompile(`(?i)\b(?:[a-z0-9-]+\.)*(?:interact\.sh|interactsh\.com|oast\.(?:pro|live|site|online|fun|me)|burpcollaborator\.net|oastify\.com|canarytokens\.com|webhook\.site|dnslog\.cn|ceye\.io)\b`)
	apiSchemaReconRegex    = regexp.MustCompile(`(?i)(?:^|/)(?:swagger(?:-ui|-resources)?(?:\.(?:json|yaml|yml|html))?|openapi\.(?:json|yaml|yml)|v[23]/api-docs|api-docs(?:\.json)?|redoc|actuator(?:/[a-z0-9_-]+)?)(?:/|\?|\s|$)|(?:\b__schema\b|\b__type\s*\()`)
	massAssignmentRegex    = regexp.MustCompile(`(?i)(?:"__proto__"|constructor\s*\.\s*prototype|"(?:is_admin|isAdmin|is_superuser|isSuperuser|is_staff)"\s*:\s*true|"(?:user_role|account_role|privilege_level)"\s*:\s*"(?:admin|superadmin|root|owner)")`)
	scannerUARegex         = regexp.MustCompile(`(?i)(?:nikto|sqlmap|nuclei|nmap|masscan|zgrab|gobuster|ffuf|dirbuster|wpscan|acunetix|nessus|openvas|hydra|metasploit|burp|artex|hexstrike|cyberstrikeai|pentestgpt|exploit/zeroday)`)
	zeroDayRuntimeRegex    = regexp.MustCompile(`(?i)(?:allow_url_include|auto_prepend_file|php://(?:input|filter|expect)|data://text/plain|\$\{jndi:(?:ldap|ldaps|rmi|dns|iiop)://|ognl\.OgnlContext|class\.module\.classLoader)`)
	ssrfMetadataRegex      = regexp.MustCompile(`(?i)(?:169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200|169\.254\.170\.2)`)
	sensitiveProbeRegex    = regexp.MustCompile(`(?i)(?:^|/)(?:\.env(?:\.local|\.prod|\.bak)?|\.git/(?:config|head)|\.aws/credentials|id_rsa|wp-config\.php|server-status)(?:\?|$|/)`)
	cmsProbeRegex          = regexp.MustCompile(`(?i)(?:^|/)(?:wp-login\.php|xmlrpc\.php|wp-admin/|wp-content/plugins/|phpmyadmin/|admin/setup\.php|administrator/index\.php)`)
)

// EvaluateAntiArtexRules applique les règles propriétaires Aegis Anti-Artex & Virtual Patching
// (complémentaires à OWASP CRS v4 : Canary Tripwire, OAST, API Schema, Mass Assignment, AI Scanners, Zero-Day).
func EvaluateAntiArtexRules(ctx domain.InspectionContext, canonicalTarget string, entropy float64) *domain.WafVerdict {
	ua := ctx.Headers.Get("User-Agent")
	authHeader := ctx.Headers.Get("Authorization")
	apiKeyHeader := ctx.Headers.Get("X-Api-Key") + " " + ctx.Headers.Get("X-Aegis-Token")
	cookieHeader := ctx.Headers.Get("Cookie")
	refererHeader := ctx.Headers.Get("Referer")
	hostHeader := ctx.Headers.Get("X-Forwarded-Host") + " " + ctx.Headers.Get("Host")

	combinedSurface := strings.Join([]string{canonicalTarget, authHeader, apiKeyHeader, cookieHeader, refererHeader, hostHeader}, " ")

	// 1. Canary Token Tripwire (score 100 — preuve mathématique de rejeu autonome)
	if m := canaryTripwireRegex.FindString(combinedSurface); m != "" {
		return &domain.WafVerdict{
			Blocked:    true,
			HTTPStatus: http.StatusForbidden,
			Decision:   domain.DecisionBlock,
			ThreatType: "CANARY_TOKEN_TRIPWIRE_TRIGGERED",
			Severity:   domain.SeverityCritical,
			RiskScore:  100,
			Entropy:    entropy,
			Pattern:    fmt.Sprintf("Piège Canary Anti-Artex déclenché : Chaînage autonome d'un secret leurre détecté (%s)", m),
			RuleEngine: "Aegis Anti-Artex Shield",
		}
	}

	// 2. OAST Blind Callback Injection
	if m := oastInboundRegex.FindString(combinedSurface); m != "" {
		return &domain.WafVerdict{
			Blocked:    true,
			HTTPStatus: http.StatusForbidden,
			Decision:   domain.DecisionBlock,
			ThreatType: "OAST_BLIND_CALLBACK_INJECTION",
			Severity:   domain.SeverityCritical,
			RiskScore:  98,
			Entropy:    entropy,
			Pattern:    fmt.Sprintf("Domaine de callback OAST offensif détecté (%s) — Neutralisation Blind SSRF/RCE Anti-Artex", m),
			RuleEngine: "Aegis Anti-Artex Shield",
		}
	}

	// 3. API Schema Discovery & GraphQL Introspection Lockdown
	if m := apiSchemaReconRegex.FindString(canonicalTarget); m != "" {
		return &domain.WafVerdict{
			Blocked:    true,
			HTTPStatus: http.StatusForbidden,
			Decision:   domain.DecisionBlock,
			ThreatType: "API_SCHEMA_RECON_BLOCKED",
			Severity:   domain.SeverityHigh,
			RiskScore:  90,
			Entropy:    entropy,
			Pattern:    fmt.Sprintf("Tentative de cartographie de schéma API ou d'introspection GraphQL bloquée (%s)", strings.TrimSpace(m)),
			RuleEngine: "Aegis Anti-Artex Shield",
		}
	}

	// 4. Anti-Mass Assignment & Prototype Pollution
	if m := massAssignmentRegex.FindString(canonicalTarget); m != "" {
		return &domain.WafVerdict{
			Blocked:    true,
			HTTPStatus: http.StatusForbidden,
			Decision:   domain.DecisionBlock,
			ThreatType: "MASS_ASSIGNMENT_PRIVILEGE_ESCALATION",
			Severity:   domain.SeverityCritical,
			RiskScore:  96,
			Entropy:    entropy,
			Pattern:    fmt.Sprintf("Tentative d'élévation de privilèges par Mass Assignment ou Prototype Pollution (%s)", m),
			RuleEngine: "Aegis Anti-Artex Shield",
		}
	}

	// 5. Virtual Patching Zero-Day Runtime / Stream Injection (PHP-CGI / FPM / JNDI / Spring4Shell)
	if m := zeroDayRuntimeRegex.FindString(canonicalTarget); m != "" {
		return &domain.WafVerdict{
			Blocked:    true,
			HTTPStatus: http.StatusForbidden,
			Decision:   domain.DecisionBlock,
			ThreatType: "ZERO_DAY_VIRTUAL_PATCH",
			Severity:   domain.SeverityCritical,
			RiskScore:  99,
			Entropy:    entropy,
			Pattern:    fmt.Sprintf("Exploit Zero-Day Runtime / Stream Injection neutralisé (%s)", m),
			RuleEngine: "Aegis Zero-Day Virtual Patch",
		}
	}

	// 6. SSRF Cloud Metadata
	if m := ssrfMetadataRegex.FindString(combinedSurface); m != "" {
		return &domain.WafVerdict{
			Blocked:    true,
			HTTPStatus: http.StatusForbidden,
			Decision:   domain.DecisionBlock,
			ThreatType: "SSRF_CLOUD_METADATA",
			Severity:   domain.SeverityCritical,
			RiskScore:  97,
			Entropy:    entropy,
			Pattern:    fmt.Sprintf("Tentative SSRF vers métadonnées Cloud bloquée (%s)", m),
			RuleEngine: "Aegis Anti-Artex Shield",
		}
	}

	// 7. Scanners de vulnérabilités & Agents Pentest IA (Nikto, SQLmap, ARTEX, Hexstrike...)
	if m := scannerUARegex.FindString(ua); m != "" {
		return &domain.WafVerdict{
			Blocked:    true,
			HTTPStatus: http.StatusForbidden,
			Decision:   domain.DecisionBlock,
			ThreatType: "PENTEST_SCANNER_DETECTED",
			Severity:   domain.SeverityHigh,
			RiskScore:  92,
			Entropy:    entropy,
			Pattern:    fmt.Sprintf("Scanner offensif ou Agent Pentest IA bloqué (User-Agent: %s)", m),
			RuleEngine: "Aegis Anti-Artex Shield",
		}
	}

	// 8. Sondes sensibles (/.env, /.git/config, wp-config.php) et sondes CMS
	pathname := strings.SplitN(ctx.URL, "?", 2)[0]
	if m := sensitiveProbeRegex.FindString(pathname); m != "" {
		return &domain.WafVerdict{
			Blocked:    true,
			HTTPStatus: http.StatusForbidden,
			Decision:   domain.DecisionBlock,
			ThreatType: "SENSITIVE_FILE_PROBE",
			Severity:   domain.SeverityHigh,
			RiskScore:  91,
			Entropy:    entropy,
			Pattern:    fmt.Sprintf("Accès à un fichier sensible ou configuration bloquée (%s)", m),
			RuleEngine: "Aegis Anti-Artex Shield",
		}
	}
	if m := cmsProbeRegex.FindString(pathname); m != "" {
		return &domain.WafVerdict{
			Blocked:    true,
			HTTPStatus: http.StatusForbidden,
			Decision:   domain.DecisionBlock,
			ThreatType: "CMS_ADMIN_PROBE",
			Severity:   domain.SeverityHigh,
			RiskScore:  90,
			Entropy:    entropy,
			Pattern:    fmt.Sprintf("Sonde CMS / panneau d'administration non autorisée (%s)", m),
			RuleEngine: "Aegis Anti-Artex Shield",
		}
	}

	return nil
}
