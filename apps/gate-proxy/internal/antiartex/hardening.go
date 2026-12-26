package antiartex

import (
	"fmt"
	"math"
	"net/http"
	"regexp"
	"strings"

	"github.com/aivo-labs/aegis/gate-proxy/internal/domain"
)

const (
	MaxTotalHeadersBytes  = 8192 // 8 Ko (Verrou n°4 P1)
	MaxSingleHeaderBytes  = 4096 // 4 Ko (Verrou n°4 P1)
	MaxHeaderCount        = 64
	MaxNestedMultiparts   = 3
)

var (
	multipartBoundaryRegex          = regexp.MustCompile(`(?i)boundary=(?:"([^"]+)"|([^\s;]+))`)
	nestedMultipartRegex            = regexp.MustCompile(`(?i)content-type\s*:\s*multipart/`)
	dangerousMultipartFilenameRegex = regexp.MustCompile(`(?i)\bfilename\s*=\s*["']?[^"'\r\n]*\.(?:php[0-9]?|phtml|phar|jsp|jspx|asp|aspx|sh|bash|cgi|pl|py|rb|exe|dll|bat|cmd|scr|war)(?:["'\s;]|$)`)
)

// InspectVolumetricLimit applique la Règle 0 (HTTP 413 Payload Too Large) AVANT la blacklist IP et le WAF.
func InspectVolumetricLimit(byteLength, maxPayloadBytes int, entropy float64) *domain.WafVerdict {
	if maxPayloadBytes <= 0 {
		maxPayloadBytes = 32768
	}
	if byteLength > maxPayloadBytes {
		return &domain.WafVerdict{
			Blocked:    true,
			HTTPStatus: http.StatusRequestEntityTooLarge,
			Decision:   domain.DecisionBlock,
			ThreatType: "OVERFLOW_PAYLOAD_413 (Virtual Patch)",
			Severity:   domain.SeverityCritical,
			RiskScore:  99,
			Entropy:    math.Max(entropy, 4.5),
			Pattern:    fmt.Sprintf("Payload volumétrique excessif (%d octets > plafond %d octets — Protection Buffer/Heap Overflow CVE-2026-109618)", byteLength, maxPayloadBytes),
			RuleEngine: "Aegis Pre-WAF Protocol Hardening",
		}
	}
	return nil
}

// InspectHeadersHardening applique le verrou P1 HTTP 431 et la protection Anti-Compression Bomb.
func InspectHeadersHardening(headers http.Header, entropy float64) *domain.WafVerdict {
	if len(headers) > MaxHeaderCount {
		return &domain.WafVerdict{
			Blocked:    true,
			HTTPStatus: http.StatusRequestHeaderFieldsTooLarge,
			Decision:   domain.DecisionBlock,
			ThreatType: "HEADER_OVERFLOW_431 (Protocol Hardening)",
			Severity:   domain.SeverityHigh,
			RiskScore:  94,
			Entropy:    math.Max(entropy, 4.2),
			Pattern:    fmt.Sprintf("Nombre d'en-têtes HTTP excessif (%d > plafond %d — Verrou P1 HTTP 431)", len(headers), MaxHeaderCount),
			RuleEngine: "Aegis Pre-WAF Protocol Hardening",
		}
	}

	totalBytes := 0
	for k, vals := range headers {
		joined := strings.Join(vals, ", ")
		entryBytes := len(k) + len(joined)
		if entryBytes > MaxSingleHeaderBytes {
			return &domain.WafVerdict{
				Blocked:    true,
				HTTPStatus: http.StatusRequestHeaderFieldsTooLarge,
				Decision:   domain.DecisionBlock,
				ThreatType: "HEADER_OVERFLOW_431 (Protocol Hardening)",
				Severity:   domain.SeverityHigh,
				RiskScore:  95,
				Entropy:    math.Max(entropy, 4.35),
				Pattern:    fmt.Sprintf("En-tête HTTP '%s' surdimensionné (%d octets > plafond %d octets — Verrou P1 HTTP 431)", k, entryBytes, MaxSingleHeaderBytes),
				RuleEngine: "Aegis Pre-WAF Protocol Hardening",
			}
		}
		totalBytes += entryBytes
	}

	if totalBytes > MaxTotalHeadersBytes {
		return &domain.WafVerdict{
			Blocked:    true,
			HTTPStatus: http.StatusRequestHeaderFieldsTooLarge,
			Decision:   domain.DecisionBlock,
			ThreatType: "HEADER_OVERFLOW_431 (Protocol Hardening)",
			Severity:   domain.SeverityHigh,
			RiskScore:  96,
			Entropy:    math.Max(entropy, 4.4),
			Pattern:    fmt.Sprintf("Volume cumulé des en-têtes HTTP excessif (%d octets > plafond %d octets — Verrou P1 HTTP 431)", totalBytes, MaxTotalHeadersBytes),
			RuleEngine: "Aegis Pre-WAF Protocol Hardening",
		}
	}

	// Anti-Compression Bomb (chaînage d'encodages multiples)
	if ce := strings.TrimSpace(headers.Get("Content-Encoding")); ce != "" {
		parts := strings.Split(ce, ",")
		nonEmpty := 0
		for _, p := range parts {
			if strings.TrimSpace(p) != "" {
				nonEmpty++
			}
		}
		if nonEmpty > 1 {
			return &domain.WafVerdict{
				Blocked:    true,
				HTTPStatus: http.StatusForbidden,
				Decision:   domain.DecisionBlock,
				ThreatType: "COMPRESSION_BOMB_DETECTED",
				Severity:   domain.SeverityCritical,
				RiskScore:  97,
				Entropy:    math.Max(entropy, 4.7),
				Pattern:    fmt.Sprintf("Chaînage Content-Encoding suspect (%s) rejeté (Protection Anti-Bombe de Décompression Verrou P1)", ce),
				RuleEngine: "Aegis Pre-WAF Protocol Hardening",
			}
		}
	}

	return nil
}

// InspectMultipartHardening vérifie la conformité RFC 2046 et bloque les uploads d'exécutables déguisés.
func InspectMultipartHardening(headers http.Header, rawBody string, entropy float64) *domain.WafVerdict {
	ct := strings.TrimSpace(headers.Get("Content-Type"))
	if !strings.HasPrefix(strings.ToLower(ct), "multipart/form-data") {
		return nil
	}

	m := multipartBoundaryRegex.FindStringSubmatch(ct)
	boundary := ""
	if len(m) >= 3 {
		boundary = strings.TrimSpace(m[1])
		if boundary == "" {
			boundary = strings.TrimSpace(m[2])
		}
	}

	if boundary == "" || len(boundary) > 70 {
		return &domain.WafVerdict{
			Blocked:    true,
			HTTPStatus: http.StatusForbidden,
			Decision:   domain.DecisionBlock,
			ThreatType: "MALFORMED_MULTIPART_RFC_VIOLATION",
			Severity:   domain.SeverityHigh,
			RiskScore:  92,
			Entropy:    entropy,
			Pattern:    "Requête multipart/form-data non conforme RFC 2046 (boundary absente ou hors bornes 1..70 octets — Verrou P1)",
			RuleEngine: "Aegis Pre-WAF Protocol Hardening",
		}
	}

	if rawBody != "" {
		if len(nestedMultipartRegex.FindAllString(rawBody, MaxNestedMultiparts+1)) > MaxNestedMultiparts {
			return &domain.WafVerdict{
				Blocked:    true,
				HTTPStatus: http.StatusForbidden,
				Decision:   domain.DecisionBlock,
				ThreatType: "MALFORMED_MULTIPART_RFC_VIOLATION",
				Severity:   domain.SeverityCritical,
				RiskScore:  96,
				Entropy:    entropy,
				Pattern:    "Imbrication multipart/form-data excessive (> 3 niveaux — Protection DoS/Parser Confusion)",
				RuleEngine: "Aegis Pre-WAF Protocol Hardening",
			}
		}

		if match := dangerousMultipartFilenameRegex.FindString(rawBody); match != "" {
			return &domain.WafVerdict{
				Blocked:    true,
				HTTPStatus: http.StatusForbidden,
				Decision:   domain.DecisionBlock,
				ThreatType: "MALICIOUS_FILE_UPLOAD_BLOCKED",
				Severity:   domain.SeverityCritical,
				RiskScore:  98,
				Entropy:    entropy,
				Pattern:    fmt.Sprintf("Upload de fichier exécutable ou webshell déguisé bloqué (%s)", strings.TrimSpace(match)),
				RuleEngine: "Aegis Pre-WAF Protocol Hardening",
			}
		}
	}

	return nil
}
