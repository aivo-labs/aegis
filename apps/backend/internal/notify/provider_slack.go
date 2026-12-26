package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"
)

// SlackNotifier diffuse les alertes Aegis sur Slack via Incoming Webhook (Block Kit).
type SlackNotifier struct {
	webhookURL string
	client     *http.Client
}

func NewSlackNotifier(webhookURL string) *SlackNotifier {
	return &SlackNotifier{
		webhookURL: webhookURL,
		client:     &http.Client{Timeout: 4 * time.Second},
	}
}

func (s *SlackNotifier) Name() string { return "slack" }

func (s *SlackNotifier) Send(ctx context.Context, alert AlertEvent) error {
	icon := "ℹ️"
	switch alert.Severity {
	case SeverityCritical:
		icon = "🚨"
	case SeverityHigh:
		icon = "🛡️"
	case SeverityMedium:
		icon = "⚠️"
	}

	payload := map[string]any{
		"text": fmt.Sprintf("%s [Aegis %s] %s — %s", icon, alert.Severity, alert.Title, alert.Summary),
		"blocks": []map[string]any{
			{
				"type": "header",
				"text": map[string]string{
					"type": "plain_text",
					"text": fmt.Sprintf("%s Aegis SOC [%s] — %s", icon, alert.Severity, alert.Title),
				},
			},
			{
				"type": "section",
				"fields": []map[string]string{
					{"type": "mrkdwn", "text": fmt.Sprintf("*Source:*\n`%s`", alert.Source)},
					{"type": "mrkdwn", "text": fmt.Sprintf("*Menace:*\n`%s`", alert.ThreatType)},
					{"type": "mrkdwn", "text": fmt.Sprintf("*IP Client:*\n`%s`", defaultDash(alert.ClientIP))},
					{"type": "mrkdwn", "text": fmt.Sprintf("*Cible / Action:*\n`%s` (%s)", defaultDash(alert.Target), defaultDash(alert.Action))},
				},
			},
			{
				"type": "context",
				"elements": []map[string]string{
					{"type": "mrkdwn", "text": fmt.Sprintf("%s • %s", alert.Summary, alert.Timestamp.UTC().Format(time.RFC3339))},
				},
			},
		},
	}

	return postJSON(ctx, s.client, s.webhookURL, payload, nil)
}

func defaultDash(v string) string {
	if v == "" {
		return "—"
	}
	return v
}

func postJSON(ctx context.Context, client *http.Client, targetURL string, payload any, extraHeaders map[string]string) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("webhook returned HTTP %d", resp.StatusCode)
	}
	return nil
}
