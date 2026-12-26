package notify

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// SMSNotifier supporte Twilio, Free Mobile et toute passerelle SMS HTTP générique par simple configuration.
type SMSNotifier struct {
	provider  string // "twilio" | "freemobile" | "generic"
	endpoint  string
	accountID string
	authToken string
	from      string
	to        string
	client    *http.Client
}

func NewSMSNotifier(provider, endpoint, accountID, authToken, from, to string) *SMSNotifier {
	p := strings.ToLower(strings.TrimSpace(provider))
	if p == "" {
		p = "generic"
	}
	return &SMSNotifier{
		provider:  p,
		endpoint:  strings.TrimSpace(endpoint),
		accountID: strings.TrimSpace(accountID),
		authToken: strings.TrimSpace(authToken),
		from:      strings.TrimSpace(from),
		to:        strings.TrimSpace(to),
		client:    &http.Client{Timeout: 5 * time.Second},
	}
}

func (s *SMSNotifier) Name() string { return "sms" }

func (s *SMSNotifier) Send(ctx context.Context, alert AlertEvent) error {
	msg := fmt.Sprintf("[Aegis %s] %s | %s | IP=%s | %s",
		alert.Severity, alert.ThreatType, defaultDash(alert.Action), defaultDash(alert.ClientIP), alert.Summary)
	if len(msg) > 158 {
		msg = msg[:155] + "..."
	}

	switch s.provider {
	case "twilio":
		targetURL := s.endpoint
		if targetURL == "" {
			targetURL = fmt.Sprintf("https://api.twilio.com/2010-04-01/Accounts/%s/Messages.json", s.accountID)
		}
		form := url.Values{
			"To":   {s.to},
			"From": {s.from},
			"Body": {msg},
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, strings.NewReader(form.Encode()))
		if err != nil {
			return err
		}
		req.SetBasicAuth(s.accountID, s.authToken)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, err := s.client.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return fmt.Errorf("twilio returned HTTP %d", resp.StatusCode)
		}
		return nil

	case "freemobile":
		targetURL := s.endpoint
		if targetURL == "" {
			targetURL = "https://smsapi.free-mobile.fr/sendmsg"
		}
		return postJSON(ctx, s.client, targetURL, map[string]string{
			"user": s.accountID,
			"pass": s.authToken,
			"msg":  msg,
		}, nil)

	default: // "generic" (OVH SMS proxy, Vonage, Brevo, passerelle interne)
		headers := map[string]string{}
		if s.authToken != "" {
			headers["Authorization"] = "Bearer " + s.authToken
		}
		return postJSON(ctx, s.client, s.endpoint, map[string]any{
			"from":     s.from,
			"to":       s.to,
			"message":  msg,
			"severity": alert.Severity,
			"source":   alert.Source,
		}, headers)
	}
}
