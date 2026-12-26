package notify

import (
	"context"
	"fmt"
	"net/http"
	"time"
)

// TeamsNotifier diffuse les alertes Aegis sur Microsoft Teams (MessageCard / Incoming Webhook).
type TeamsNotifier struct {
	webhookURL string
	client     *http.Client
}

func NewTeamsNotifier(webhookURL string) *TeamsNotifier {
	return &TeamsNotifier{
		webhookURL: webhookURL,
		client:     &http.Client{Timeout: 4 * time.Second},
	}
}

func (t *TeamsNotifier) Name() string { return "teams" }

func (t *TeamsNotifier) Send(ctx context.Context, alert AlertEvent) error {
	themeColor := "0078D7"
	switch alert.Severity {
	case SeverityCritical:
		themeColor = "DC2626"
	case SeverityHigh:
		themeColor = "EA580C"
	case SeverityMedium:
		themeColor = "D97706"
	}

	payload := map[string]any{
		"@type":      "MessageCard",
		"@context":   "http://schema.org/extensions",
		"themeColor": themeColor,
		"summary":    fmt.Sprintf("[Aegis %s] %s", alert.Severity, alert.Title),
		"sections": []map[string]any{
			{
				"activityTitle":    fmt.Sprintf("🛡️ Aegis SOC [%s] — %s", alert.Severity, alert.Title),
				"activitySubtitle": alert.Timestamp.UTC().Format(time.RFC3339),
				"text":             alert.Summary,
				"facts": []map[string]string{
					{"name": "Source", "value": defaultDash(alert.Source)},
					{"name": "Menace", "value": defaultDash(alert.ThreatType)},
					{"name": "IP Client", "value": defaultDash(alert.ClientIP)},
					{"name": "Cible", "value": defaultDash(alert.Target)},
					{"name": "Action", "value": defaultDash(alert.Action)},
				},
			},
		},
	}

	return postJSON(ctx, t.client, t.webhookURL, payload, nil)
}
