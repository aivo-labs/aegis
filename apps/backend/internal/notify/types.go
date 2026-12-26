package notify

import (
	"os"
	"strconv"
	"strings"
	"time"
)

// Severity classe le niveau d'urgence d'une alerte temps réel.
type Severity string

const (
	SeverityInfo     Severity = "INFO"
	SeverityMedium   Severity = "MEDIUM"
	SeverityHigh     Severity = "HIGH"
	SeverityCritical Severity = "CRITICAL"
)

// Rank retourne un poids numérique croissant pour le filtrage par seuil minimal.
func (s Severity) Rank() int {
	switch strings.ToUpper(string(s)) {
	case "CRITICAL":
		return 4
	case "HIGH":
		return 3
	case "MEDIUM":
		return 2
	default:
		return 1
	}
}

// ParseSeverity normalise une chaîne en Severity (défaut HIGH).
func ParseSeverity(raw string) Severity {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "CRITICAL":
		return SeverityCritical
	case "HIGH":
		return SeverityHigh
	case "MEDIUM":
		return SeverityMedium
	case "INFO", "LOW":
		return SeverityInfo
	default:
		return SeverityHigh
	}
}

// AlertEvent représente un événement de sécurité normalisé diffusé vers tous les canaux actifs.
type AlertEvent struct {
	ID           string         `json:"id"`
	Source       string         `json:"source"` // INGRESS_WAF | EGRESS_DNS | KERNEL_AGENT | CVE_MONITOR | TEST
	Severity     Severity       `json:"severity"`
	Title        string         `json:"title"`
	Summary      string         `json:"summary"`
	ThreatType   string         `json:"threat_type"`
	ClientIP     string         `json:"client_ip,omitempty"`
	Target       string         `json:"target,omitempty"`
	NodeHostname string         `json:"node_hostname,omitempty"`
	Action       string         `json:"action,omitempty"`
	Timestamp    time.Time      `json:"timestamp"`
	Metadata     map[string]any `json:"metadata,omitempty"`
}

// DedupKey construit la clé anti-tempête d'alertes.
func (a AlertEvent) DedupKey() string {
	return strings.Join([]string{a.Source, a.ThreatType, a.ClientIP, a.Target}, "|")
}

// Config regroupe la configuration multi-canaux lue depuis les variables d'environnement.
type Config struct {
	Providers   []string
	MinSeverity Severity
	Cooldown    time.Duration

	SlackWebhookURL   string
	DiscordWebhookURL string
	TeamsWebhookURL   string

	SMTPHost     string
	SMTPPort     int
	SMTPUser     string
	SMTPPassword string
	SMTPFrom     string
	SMTPTo       []string

	SMSProvider  string // "twilio" | "freemobile" | "generic"
	SMSURL       string
	SMSAccountID string
	SMSAuthToken string
	SMSFrom      string
	SMSTo        string

	WebhookURL    string
	WebhookSecret string
}

// LoadConfigFromEnv charge la configuration de notifications depuis l'environnement.
func LoadConfigFromEnv() Config {
	cooldownSec := 60
	if raw := strings.TrimSpace(os.Getenv("AEGIS_NOTIFY_COOLDOWN_SEC")); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v >= 0 {
			cooldownSec = v
		}
	}

	smtpPort := 587
	if raw := strings.TrimSpace(os.Getenv("AEGIS_NOTIFY_SMTP_PORT")); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v > 0 {
			smtpPort = v
		}
	}

	return Config{
		Providers:         splitLowerCSV(os.Getenv("AEGIS_NOTIFY_PROVIDERS")),
		MinSeverity:       ParseSeverity(os.Getenv("AEGIS_NOTIFY_MIN_SEVERITY")),
		Cooldown:          time.Duration(cooldownSec) * time.Second,
		SlackWebhookURL:   strings.TrimSpace(os.Getenv("AEGIS_NOTIFY_SLACK_WEBHOOK_URL")),
		DiscordWebhookURL: strings.TrimSpace(os.Getenv("AEGIS_NOTIFY_DISCORD_WEBHOOK_URL")),
		TeamsWebhookURL:   strings.TrimSpace(os.Getenv("AEGIS_NOTIFY_TEAMS_WEBHOOK_URL")),
		SMTPHost:          strings.TrimSpace(os.Getenv("AEGIS_NOTIFY_SMTP_HOST")),
		SMTPPort:          smtpPort,
		SMTPUser:          strings.TrimSpace(os.Getenv("AEGIS_NOTIFY_SMTP_USER")),
		SMTPPassword:      strings.TrimSpace(os.Getenv("AEGIS_NOTIFY_SMTP_PASSWORD")),
		SMTPFrom:          strings.TrimSpace(os.Getenv("AEGIS_NOTIFY_SMTP_FROM")),
		SMTPTo:            splitCSV(os.Getenv("AEGIS_NOTIFY_SMTP_TO")),
		SMSProvider:       strings.ToLower(strings.TrimSpace(os.Getenv("AEGIS_NOTIFY_SMS_PROVIDER"))),
		SMSURL:            strings.TrimSpace(os.Getenv("AEGIS_NOTIFY_SMS_URL")),
		SMSAccountID:      strings.TrimSpace(os.Getenv("AEGIS_NOTIFY_SMS_ACCOUNT_ID")),
		SMSAuthToken:      strings.TrimSpace(os.Getenv("AEGIS_NOTIFY_SMS_AUTH_TOKEN")),
		SMSFrom:           strings.TrimSpace(os.Getenv("AEGIS_NOTIFY_SMS_FROM")),
		SMSTo:             strings.TrimSpace(os.Getenv("AEGIS_NOTIFY_SMS_TO")),
		WebhookURL:        strings.TrimSpace(os.Getenv("AEGIS_NOTIFY_WEBHOOK_URL")),
		WebhookSecret:     strings.TrimSpace(os.Getenv("AEGIS_NOTIFY_WEBHOOK_SECRET")),
	}
}

func splitCSV(raw string) []string {
	var out []string
	for _, s := range strings.Split(raw, ",") {
		if t := strings.TrimSpace(s); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func splitLowerCSV(raw string) []string {
	var out []string
	for _, s := range strings.Split(raw, ",") {
		if t := strings.ToLower(strings.TrimSpace(s)); t != "" {
			out = append(out, t)
		}
	}
	return out
}
