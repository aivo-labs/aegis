package notify

import (
	"context"
	"fmt"
	"net/http"
	"time"
)

// DiscordNotifier diffuse les alertes Aegis sur Discord via Embeds colorés par sévérité.
type DiscordNotifier struct {
	webhookURL string
	client     *http.Client
}

func NewDiscordNotifier(webhookURL string) *DiscordNotifier {
	return &DiscordNotifier{
		webhookURL: webhookURL,
		client:     &http.Client{Timeout: 4 * time.Second},
	}
}

func (d *DiscordNotifier) Name() string { return "discord" }

func (d *DiscordNotifier) Send(ctx context.Context, alert AlertEvent) error {
	color := 3447003 // Bleu INFO
	switch alert.Severity {
	case SeverityCritical:
		color = 15158332 // Rouge
	case SeverityHigh:
		color = 15105570 // Orange
	case SeverityMedium:
		color = 15844367 // Jaune
	}

	payload := map[string]any{
		"username": "Aegis Sovereign SOC",
		"embeds": []map[string]any{
			{
				"title":       fmt.Sprintf("[%s] %s", alert.Severity, alert.Title),
				"description": alert.Summary,
				"color":       color,
				"timestamp":   alert.Timestamp.UTC().Format(time.RFC3339),
				"fields": []map[string]any{
					{"name": "Source", "value": defaultDash(alert.Source), "inline": true},
					{"name": "Menace", "value": defaultDash(alert.ThreatType), "inline": true},
					{"name": "Action", "value": defaultDash(alert.Action), "inline": true},
					{"name": "IP Client", "value": defaultDash(alert.ClientIP), "inline": true},
					{"name": "Cible", "value": defaultDash(alert.Target), "inline": false},
				},
			},
		},
	}

	return postJSON(ctx, d.client, d.webhookURL, payload, nil)
}
