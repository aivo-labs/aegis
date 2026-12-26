package config

import (
	"os"
	"strconv"
	"strings"
	"time"
)

// Config regroupe l'ensemble de la configuration injectée au démarrage d'Aegis Egress Gateway.
type Config struct {
	TenantID           string
	GateAPIURL         string
	ListenPort         int
	UpstreamDNS        []string
	SystemOneAPIURL    string
	SystemOneModelName string
	SystemOneAPIKey    string
	ProtectionEnabled  bool
	AllowlistTTL       time.Duration
}

// LoadFromEnv charge la configuration depuis les variables d'environnement avec des valeurs par défaut sûres.
func LoadFromEnv() Config {
	port := 5053
	if raw := strings.TrimSpace(os.Getenv("EGRESS_LISTEN_PORT")); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 && parsed <= 65535 {
			port = parsed
		}
	}

	ttlSec := 60
	if raw := strings.TrimSpace(os.Getenv("EGRESS_ALLOWLIST_TTL_SEC")); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 {
			ttlSec = parsed
		}
	}

	upstreamRaw := getEnvOrDefault("EGRESS_UPSTREAM_DNS", "1.1.1.1:53,9.9.9.9:53")
	var upstreams []string
	for _, entry := range strings.Split(upstreamRaw, ",") {
		addr := strings.TrimSpace(entry)
		if addr == "" {
			continue
		}
		if !strings.Contains(addr, ":") {
			addr += ":53"
		}
		upstreams = append(upstreams, addr)
	}

	return Config{
		TenantID:           getEnvOrDefault("AEGIS_TENANT_ID", "00000000-0000-0000-0000-000000000001"),
		GateAPIURL:         getEnvOrDefault("AEGIS_GATE_API_URL", "http://backend:80/api/v1/gate/telemetry/egress"),
		ListenPort:         port,
		UpstreamDNS:        upstreams,
		SystemOneAPIURL:    getEnvOrDefault("SYSTEMONE_API_URL", "http://ollama-nimble:11434/api/generate"),
		SystemOneModelName: getEnvOrDefault("SYSTEMONE_MODEL_NAME", "nimble"),
		SystemOneAPIKey:    strings.TrimSpace(os.Getenv("SYSTEMONE_API_KEY")),
		ProtectionEnabled:  strings.ToLower(strings.TrimSpace(os.Getenv("AEGIS_PROTECTION_ENABLED"))) != "false",
		AllowlistTTL:       time.Duration(ttlSec) * time.Second,
	}
}

func getEnvOrDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}
