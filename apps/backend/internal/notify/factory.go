package notify

import (
	"log"
	"strings"
)

// NewDispatcherFromConfig instancie dynamiquement tous les canaux activés dans cfg.Providers.
// Changer de canal se fait par simple configuration (AEGIS_NOTIFY_PROVIDERS=slack,email,discord,teams,sms,webhook).
func NewDispatcherFromConfig(cfg Config) *Dispatcher {
	var notifiers []Notifier
	seen := make(map[string]struct{})

	for _, rawName := range cfg.Providers {
		name := strings.ToLower(strings.TrimSpace(rawName))
		if name == "" {
			continue
		}
		if _, dup := seen[name]; dup {
			continue
		}
		seen[name] = struct{}{}

		switch name {
		case "slack":
			if cfg.SlackWebhookURL != "" {
				notifiers = append(notifiers, NewSlackNotifier(cfg.SlackWebhookURL))
			} else {
				log.Println("⚠️ [Aegis Notify] Canal 'slack' demandé mais AEGIS_NOTIFY_SLACK_WEBHOOK_URL est vide")
			}
		case "discord":
			if cfg.DiscordWebhookURL != "" {
				notifiers = append(notifiers, NewDiscordNotifier(cfg.DiscordWebhookURL))
			} else {
				log.Println("⚠️ [Aegis Notify] Canal 'discord' demandé mais AEGIS_NOTIFY_DISCORD_WEBHOOK_URL est vide")
			}
		case "teams":
			if cfg.TeamsWebhookURL != "" {
				notifiers = append(notifiers, NewTeamsNotifier(cfg.TeamsWebhookURL))
			} else {
				log.Println("⚠️ [Aegis Notify] Canal 'teams' demandé mais AEGIS_NOTIFY_TEAMS_WEBHOOK_URL est vide")
			}
		case "email", "smtp":
			if cfg.SMTPHost != "" && cfg.SMTPFrom != "" && len(cfg.SMTPTo) > 0 {
				notifiers = append(notifiers, NewEmailNotifier(
					cfg.SMTPHost, cfg.SMTPPort, cfg.SMTPUser, cfg.SMTPPassword, cfg.SMTPFrom, cfg.SMTPTo,
				))
			} else {
				log.Println("⚠️ [Aegis Notify] Canal 'email' demandé mais AEGIS_NOTIFY_SMTP_HOST/FROM/TO incomplet")
			}
		case "sms":
			if cfg.SMSURL != "" || (cfg.SMSProvider == "twilio" && cfg.SMSAccountID != "") || cfg.SMSProvider == "freemobile" {
				notifiers = append(notifiers, NewSMSNotifier(
					cfg.SMSProvider, cfg.SMSURL, cfg.SMSAccountID, cfg.SMSAuthToken, cfg.SMSFrom, cfg.SMSTo,
				))
			} else {
				log.Println("⚠️ [Aegis Notify] Canal 'sms' demandé mais configuration AEGIS_NOTIFY_SMS_* incomplète")
			}
		case "webhook":
			if cfg.WebhookURL != "" {
				notifiers = append(notifiers, NewWebhookNotifier(cfg.WebhookURL, cfg.WebhookSecret))
			} else {
				log.Println("⚠️ [Aegis Notify] Canal 'webhook' demandé mais AEGIS_NOTIFY_WEBHOOK_URL est vide")
			}
		default:
			log.Printf("⚠️ [Aegis Notify] Canal inconnu ignoré : '%s'", name)
		}
	}

	if len(notifiers) > 0 {
		names := make([]string, len(notifiers))
		for i, n := range notifiers {
			names[i] = n.Name()
		}
		log.Printf("🔔 [Aegis Notify] Moteur d'alerting temps réel actif : canaux=[%s] | min_severity=%s | cooldown=%ds",
			strings.Join(names, ", "), cfg.MinSeverity, int(cfg.Cooldown.Seconds()))
	}

	return NewDispatcher(notifiers, cfg.MinSeverity, cfg.Cooldown)
}

// NewDispatcherFromEnv charge la configuration depuis les variables d'environnement et initialise le Dispatcher.
func NewDispatcherFromEnv() *Dispatcher {
	return NewDispatcherFromConfig(LoadConfigFromEnv())
}
