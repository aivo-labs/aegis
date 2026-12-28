package config

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"log"
	"os"
	"strconv"
	"strings"
)

// OIDCConfig regroupe la configuration OIDC / PKCE du Pure BFF.
type OIDCConfig struct {
	IssuerURL             string
	ClientID              string
	ClientSecret          string
	RedirectURI           string
	AuthorizationEndpoint string
	TokenEndpoint         string
	EndSessionEndpoint    string
}

// Config regroupe toute la configuration d'Aegis Gate PEP & WAF injectée au démarrage.
type Config struct {
	Port                     int
	BackendURL               string
	WebURL                   string
	TelemetryURL             string
	TenantID                 string
	SessionSecret            string
	InternalAdminToken       string
	TrustedProxies           []string
	ExemptIPs                []string
	IsCTFMode                bool
	AllowDemoAuth            bool
	DefaultMaxPayloadBytes   int
	DefaultProtectionEnabled bool
	DefaultStealthBlock      bool
	DefaultTarpitEnabled     bool
	DefaultCanaryHoneypot    bool
	WafParanoiaLevel         int
	RestAPIHosts             []string
	UpstreamRouting          map[string]string
	NodeMode                 string // "control-plane" ou "edge"
	NodeHostname             string
	EgressGatewayURL         string
	OIDC                     OIDCConfig
}

// LoadFromEnv charge la configuration depuis l'environnement avec génération de secrets éphémères sûrs si absents.
func LoadFromEnv() Config {
	backendURL := getEnv("BACKEND_URL", "http://backend:80")

	port := parseIntEnv("GATE_PORT", 8000)
	maxPayload := parseIntEnv("AEGIS_MAX_PAYLOAD_BYTES", 32768)
	paranoia := parseIntEnv("AEGIS_WAF_PARANOIA_LEVEL", 1)
	if paranoia < 1 || paranoia > 4 {
		paranoia = 1
	}

	upstreamRouting := parseUpstreamRouting(os.Getenv("AEGIS_UPSTREAM_ROUTING"))

	sessionSecret := strings.TrimSpace(os.Getenv("BFF_SESSION_SECRET"))
	if sessionSecret == "" {
		sessionSecret = strings.TrimSpace(os.Getenv("APP_SECRET"))
	}
	if sessionSecret == "" ||
		strings.Contains(sessionSecret, "aegis_sovereign_session_secret") ||
		strings.Contains(sessionSecret, "ctf_aegis_bff_session_secret") {
		sessionSecret = randomHex(32)
		log.Println("⚠️ [Aegis Gate Security] BFF_SESSION_SECRET absent ou valeur par défaut détectée — génération d'une clé aléatoire éphémère (256-bit).")
	}

	internalToken := strings.TrimSpace(os.Getenv("AEGIS_INTERNAL_TOKEN"))
	if internalToken == "" {
		internalToken = randomHex(32)
	}

	trustedRaw := getEnv("AEGIS_TRUSTED_PROXIES", "127.0.0.1,::1,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16")
	trustedProxies := splitCSV(trustedRaw)

	exemptIPs := append(
		splitCSV(os.Getenv("AEGIS_ADMIN_IPS")),
		splitCSV(os.Getenv("AEGIS_EXEMPT_IPS"))...,
	)

	isCTF := strings.EqualFold(strings.TrimSpace(os.Getenv("AEGIS_CTF_MODE")), "true")
	allowDemo := !isCTF && strings.EqualFold(strings.TrimSpace(os.Getenv("AEGIS_ALLOW_DEMO_AUTH")), "true")

	nodeMode := "control-plane"
	if strings.EqualFold(strings.TrimSpace(os.Getenv("AEGIS_NODE_MODE")), "edge") {
		nodeMode = "edge"
	}

	nodeHostname := strings.TrimSpace(os.Getenv("AEGIS_NODE_HOSTNAME"))
	if nodeHostname == "" {
		nodeHostname = strings.TrimSpace(os.Getenv("AEGIS_SERVER_ID"))
	}

	return Config{
		Port:                     port,
		BackendURL:               backendURL,
		WebURL:                   getEnv("WEB_URL", "http://web:80"),
		TelemetryURL:             getEnv("AEGIS_GATE_API_URL", backendURL+"/api/v1/gate/telemetry/ingress"),
		TenantID:                 getEnv("AEGIS_TENANT_ID", "00000000-0000-0000-0000-000000000001"),
		SessionSecret:            sessionSecret,
		InternalAdminToken:       internalToken,
		TrustedProxies:           trustedProxies,
		ExemptIPs:                exemptIPs,
		IsCTFMode:                isCTF,
		AllowDemoAuth:            allowDemo,
		DefaultMaxPayloadBytes:   maxPayload,
		DefaultProtectionEnabled: !strings.EqualFold(strings.TrimSpace(os.Getenv("AEGIS_PROTECTION_ENABLED")), "false"),
		DefaultStealthBlock:      strings.EqualFold(strings.TrimSpace(os.Getenv("AEGIS_STEALTH_BLOCK")), "true"),
		DefaultTarpitEnabled:     strings.EqualFold(strings.TrimSpace(os.Getenv("AEGIS_TARPIT_ENABLED")), "true"),
		DefaultCanaryHoneypot:    strings.EqualFold(strings.TrimSpace(os.Getenv("AEGIS_CANARY_HONEYPOT")), "true"),
		WafParanoiaLevel:         paranoia,
		RestAPIHosts:             splitCSV(os.Getenv("AEGIS_REST_API_HOSTS")),
		UpstreamRouting:          upstreamRouting,
		NodeMode:                 nodeMode,
		NodeHostname:             nodeHostname,
		EgressGatewayURL:         getEnv("EGRESS_GATEWAY_URL", "http://egress-gateway:5053"),
		OIDC: OIDCConfig{
			IssuerURL:             strings.TrimSpace(os.Getenv("OIDC_ISSUER_URL")),
			ClientID:              getEnv("OIDC_CLIENT_ID", "aegis-cockpit"),
			ClientSecret:          strings.TrimSpace(os.Getenv("OIDC_CLIENT_SECRET")),
			RedirectURI:           strings.TrimSpace(os.Getenv("OIDC_REDIRECT_URI")),
			AuthorizationEndpoint: strings.TrimSpace(os.Getenv("OIDC_AUTHORIZATION_ENDPOINT")),
			TokenEndpoint:         strings.TrimSpace(os.Getenv("OIDC_TOKEN_ENDPOINT")),
			EndSessionEndpoint:    strings.TrimSpace(os.Getenv("OIDC_END_SESSION_ENDPOINT")),
		},
	}
}

func parseUpstreamRouting(raw string) map[string]string {
	out := make(map[string]string)
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return out
	}
	var parsed map[string]string
	if err := json.Unmarshal([]byte(raw), &parsed); err == nil {
		for k, v := range parsed {
			out[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
		}
		return out
	}
	for _, pair := range strings.Split(raw, ",") {
		parts := strings.SplitN(pair, "=", 2)
		if len(parts) == 2 {
			k := strings.ToLower(strings.TrimSpace(parts[0]))
			v := strings.TrimSpace(parts[1])
			if k != "" && v != "" {
				out[k] = v
			}
		}
	}
	return out
}

func getEnv(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func parseIntEnv(key string, fallback int) int {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback
	}
	if n, err := strconv.Atoi(raw); err == nil && n > 0 {
		return n
	}
	return fallback
}

func splitCSV(raw string) []string {
	var out []string
	for _, s := range strings.Split(raw, ",") {
		if trimmed := strings.TrimSpace(s); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
