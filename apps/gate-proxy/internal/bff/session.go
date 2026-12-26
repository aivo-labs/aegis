package bff

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

const (
	SessionCookieName  = "__Host-aegis_session"
	FallbackCookieName = "aegis_session"
)

// UserSession représente la session utilisateur scellée dans le cookie HttpOnly AES-256-GCM.
type UserSession struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Email     string `json:"email"`
	Role      string `json:"role"` // "admin" | "secops" | "auditor" | "viewer"
	TenantID  string `json:"tenantId"`
	Exp       int64  `json:"exp"` // Timestamp Unix en millisecondes
	CreatedAt int64  `json:"createdAt"`
	CtxHash   string `json:"ctxHash,omitempty"`
}

// ClientContext transporte les métadonnées client utilisées pour le Context-Binding anti-rejeu.
type ClientContext struct {
	UserAgent string
	ClientIP  string
}

// ExtractSubnetPrefix extrait un préfixe stable (/24 IPv4, /64 IPv6, ou "local-net" pour RFC1918/loopback).
func ExtractSubnetPrefix(ip string) string {
	clean := strings.TrimPrefix(strings.TrimSpace(ip), "::ffff:")
	if clean == "" || isPrivateOrLocalIP(clean) {
		return "local-net"
	}
	if strings.Contains(clean, ".") {
		parts := strings.Split(clean, ".")
		if len(parts) == 4 {
			return fmt.Sprintf("%s.%s.%s.0/24", parts[0], parts[1], parts[2])
		}
	}
	if strings.Contains(clean, ":") {
		parts := strings.Split(clean, ":")
		if len(parts) > 4 {
			parts = parts[:4]
		}
		return strings.Join(parts, ":") + "::/64"
	}
	return "local-net"
}

func isPrivateOrLocalIP(ip string) bool {
	lower := strings.ToLower(ip)
	if lower == "::1" || lower == "localhost" || strings.HasPrefix(lower, "127.") ||
		strings.HasPrefix(lower, "10.") || strings.HasPrefix(lower, "192.168.") ||
		strings.HasPrefix(lower, "fe80:") || strings.HasPrefix(lower, "fc00:") || strings.HasPrefix(lower, "fd00:") {
		return true
	}
	if strings.HasPrefix(lower, "172.") {
		parts := strings.Split(lower, ".")
		if len(parts) >= 2 && len(parts[1]) == 2 && parts[1] >= "16" && parts[1] <= "31" {
			return true
		}
	}
	return false
}

// ComputeClientContextHash calcule l'empreinte SHA-256 (16 hex) liant User-Agent et sous-réseau IP.
func ComputeClientContextHash(userAgent, clientIP string) string {
	normUA := strings.ToLower(strings.TrimSpace(userAgent))
	if normUA == "" {
		normUA = "unknown"
	}
	subnet := ExtractSubnetPrefix(clientIP)
	sum := sha256.Sum256([]byte("aegis_ctx_v1|" + normUA + "|" + subnet))
	return hex.EncodeToString(sum[:])[:16]
}

// VerifySessionContext vérifie que le cookie scellé correspond bien au contexte client courant.
func VerifySessionContext(session *UserSession, ctx *ClientContext) bool {
	if session == nil || session.CtxHash == "" || ctx == nil {
		return true
	}
	expected := ComputeClientContextHash(ctx.UserAgent, ctx.ClientIP)
	return session.CtxHash == expected
}

func deriveKey(secret string) []byte {
	if secret == "" {
		secret = "aegis_default_sovereign_secret_key_32b!"
	}
	sum := sha256.Sum256([]byte(secret))
	return sum[:]
}

// SealSession chiffre et scelle la session en AES-256-GCM au format binaire [IV(12) | AuthTag(16) | Ciphertext] base64url.
func SealSession(session UserSession, secret string) (string, error) {
	key := deriveKey(secret)
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}

	iv := make([]byte, 12)
	if _, err := rand.Read(iv); err != nil {
		return "", err
	}

	plaintext, err := json.Marshal(session)
	if err != nil {
		return "", err
	}

	// Go cipher.AEAD.Seal retourne [Ciphertext | AuthTag(16)] ; nous réordonnons en [IV(12) | AuthTag(16) | Ciphertext]
	// pour préserver une compatibilité binaire 100 % avec les cookies existants.
	sealed := gcm.Seal(nil, iv, plaintext, nil)
	tagOffset := len(sealed) - gcm.Overhead()
	ciphertext := sealed[:tagOffset]
	authTag := sealed[tagOffset:]

	combined := make([]byte, 0, len(iv)+len(authTag)+len(ciphertext))
	combined = append(combined, iv...)
	combined = append(combined, authTag...)
	combined = append(combined, ciphertext...)

	return base64.RawURLEncoding.EncodeToString(combined), nil
}

// UnsealSession déchiffre, authentifie et vérifie l'expiration d'un cookie de session.
func UnsealSession(sealed, secret string) *UserSession {
	if sealed == "" {
		return nil
	}
	combined, err := base64.RawURLEncoding.DecodeString(sealed)
	if err != nil {
		combined, err = base64.URLEncoding.DecodeString(sealed)
		if err != nil {
			return nil
		}
	}
	if len(combined) < 28 {
		return nil
	}

	iv := combined[:12]
	authTag := combined[12:28]
	ciphertext := combined[28:]

	key := deriveKey(secret)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil
	}

	reordered := make([]byte, 0, len(ciphertext)+len(authTag))
	reordered = append(reordered, ciphertext...)
	reordered = append(reordered, authTag...)

	plaintext, err := gcm.Open(nil, iv, reordered, nil)
	if err != nil {
		return nil
	}

	var session UserSession
	if err := json.Unmarshal(plaintext, &session); err != nil {
		return nil
	}
	if session.Exp <= 0 || session.Exp < time.Now().UnixMilli() {
		return nil
	}
	return &session
}

// ExtractSessionFromRequest extrait et valide la session depuis les cookies HTTP d'une requête.
func ExtractSessionFromRequest(r *http.Request, secret string, ctx *ClientContext) *UserSession {
	if r == nil {
		return nil
	}
	for _, name := range []string{SessionCookieName, FallbackCookieName} {
		if c, err := r.Cookie(name); err == nil && c.Value != "" {
			if session := UnsealSession(c.Value, secret); session != nil {
				if VerifySessionContext(session, ctx) {
					return session
				}
				return nil
			}
		}
	}
	return nil
}

// SerializeSessionCookie construit le header Set-Cookie durci (HttpOnly, SameSite=Lax, __Host- en HTTPS).
func SerializeSessionCookie(sealed string, isHTTPS bool, maxAgeSec int) string {
	name := FallbackCookieName
	secureFlag := ""
	if isHTTPS {
		name = SessionCookieName
		secureFlag = "; Secure"
	}
	return fmt.Sprintf("%s=%s; Path=/; HttpOnly; SameSite=Lax; Max-Age=%d%s", name, sealed, maxAgeSec, secureFlag)
}

// SerializeLogoutCookie génère le Set-Cookie de révocation immédiate (Max-Age=0).
func SerializeLogoutCookie(isHTTPS bool) string {
	name := FallbackCookieName
	secureFlag := ""
	if isHTTPS {
		name = SessionCookieName
		secureFlag = "; Secure"
	}
	return fmt.Sprintf("%s=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0%s", name, secureFlag)
}
