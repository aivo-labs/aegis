package antiartex

import (
	"encoding/base64"
	"html"
	"net/url"
	"regexp"
	"strings"
)

var (
	sqlCommentRegex    = regexp.MustCompile(`/\*[\s\S]*?\*/`)
	base64TokenRegex   = regexp.MustCompile(`[A-Za-z0-9+/]{20,}={0,2}`)
	multiSlashRegex    = regexp.MustCompile(`/{2,}`)
	hexEscapeRegex     = regexp.MustCompile(`\\x([0-9a-fA-F]{2})`)
	unicodeEscapeRegex = regexp.MustCompile(`\\u([0-9a-fA-F]{4})`)
)

// CanonicalizeInput effectue une normalisation multi-passes (URL decode, HTML entities,
// suppression null-bytes et commentaires SQL inline, normalisation des séparateurs et décodage Base64 embarqué).
func CanonicalizeInput(raw string) string {
	if raw == "" {
		return ""
	}
	current := raw

	// Jusqu'à 3 passes de décodage URL récursif
	for i := 0; i < 3; i++ {
		decoded, err := url.QueryUnescape(current)
		if err != nil || decoded == current {
			break
		}
		current = decoded
	}

	// Décodage entités HTML (&lt;script&gt;, &#x27;, etc.)
	current = html.UnescapeString(current)

	// Décodage des séquences \xHH et \uHHHH
	current = hexEscapeRegex.ReplaceAllStringFunc(current, func(m string) string {
		if len(m) != 4 {
			return m
		}
		var b byte
		for _, ch := range m[2:] {
			b <<= 4
			switch {
			case ch >= '0' && ch <= '9':
				b |= byte(ch - '0')
			case ch >= 'a' && ch <= 'f':
				b |= byte(ch-'a') + 10
			case ch >= 'A' && ch <= 'F':
				b |= byte(ch-'A') + 10
			}
		}
		return string([]byte{b})
	})
	current = unicodeEscapeRegex.ReplaceAllStringFunc(current, func(m string) string {
		if len(m) != 6 {
			return m
		}
		var r rune
		for _, ch := range m[2:] {
			r <<= 4
			switch {
			case ch >= '0' && ch <= '9':
				r |= ch - '0'
			case ch >= 'a' && ch <= 'f':
				r |= (ch - 'a') + 10
			case ch >= 'A' && ch <= 'F':
				r |= (ch - 'A') + 10
			}
		}
		return string(r)
	})

	// Suppression null bytes & commentaires SQL inline (ex: UN/**/ION SE/**/LECT)
	current = strings.ReplaceAll(current, "\x00", "")
	current = sqlCommentRegex.ReplaceAllString(current, " ")
	current = strings.ReplaceAll(current, "\\", "/")
	current = multiSlashRegex.ReplaceAllString(current, "/")

	// Décodage opportuniste de payloads Base64 embarqués contenant des caractères ASCII imprimables
	matches := base64TokenRegex.FindAllString(current, 4)
	var extraDecoded []string
	for _, tok := range matches {
		decodedBytes, err := base64.StdEncoding.DecodeString(tok)
		if err != nil {
			decodedBytes, err = base64.RawStdEncoding.DecodeString(tok)
		}
		if err == nil && len(decodedBytes) >= 8 && isMostlyPrintableASCII(decodedBytes) {
			extraDecoded = append(extraDecoded, string(decodedBytes))
		}
	}
	if len(extraDecoded) > 0 {
		current = current + " " + strings.Join(extraDecoded, " ")
	}

	return current
}

func isMostlyPrintableASCII(b []byte) bool {
	printable := 0
	for _, c := range b {
		if (c >= 32 && c <= 126) || c == '\n' || c == '\r' || c == '\t' {
			printable++
		}
	}
	return float64(printable)/float64(len(b)) >= 0.85
}
