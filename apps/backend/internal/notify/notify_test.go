package notify

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestDispatcher_FactoryMultiChannelFanOutAndHMAC(t *testing.T) {
	var slackHits, discordHits, teamsHits, smsHits, webhookHits atomic.Int32
	var gotSignature, gotWebhookBody string

	slackSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		slackHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer slackSrv.Close()

	discordSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		discordHits.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer discordSrv.Close()

	teamsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		teamsHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer teamsSrv.Close()

	smsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		smsHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer smsSrv.Close()

	webhookSecret := "super_secret_hmac_key"
	webhookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		gotWebhookBody = string(body)
		gotSignature = r.Header.Get("X-Aegis-Signature")
		webhookHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer webhookSrv.Close()

	cfg := Config{
		Providers:         []string{"slack", "discord", "teams", "sms", "webhook"},
		MinSeverity:       SeverityHigh,
		Cooldown:          60 * time.Second,
		SlackWebhookURL:   slackSrv.URL,
		DiscordWebhookURL: discordSrv.URL,
		TeamsWebhookURL:   teamsSrv.URL,
		SMSProvider:       "generic",
		SMSURL:            smsSrv.URL,
		SMSTo:             "+33600000000",
		WebhookURL:        webhookSrv.URL,
		WebhookSecret:     webhookSecret,
	}

	disp := NewDispatcherFromConfig(cfg)
	defer disp.Close()

	if len(disp.ActiveProviders()) != 5 {
		t.Fatalf("expected 5 active providers, got %v", disp.ActiveProviders())
	}

	alert := AlertEvent{
		ID:         "evt-1",
		Source:     "INGRESS_WAF",
		Severity:   SeverityCritical,
		Title:      "Attaque SQLi Bloquée",
		Summary:    "OWASP CRS v4 #942100",
		ThreatType: "SQL_INJECTION",
		ClientIP:   "185.220.101.99",
		Target:     "/api/v1/search",
		Action:     "BLOCK",
		Timestamp:  time.Now().UTC(),
	}

	results := disp.SendSync(context.Background(), alert)
	for name, err := range results {
		if err != nil {
			t.Fatalf("provider %s failed: %v", name, err)
		}
	}

	if slackHits.Load() != 1 || discordHits.Load() != 1 || teamsHits.Load() != 1 || smsHits.Load() != 1 || webhookHits.Load() != 1 {
		t.Fatalf("expected 1 hit per provider, got slack=%d discord=%d teams=%d sms=%d webhook=%d",
			slackHits.Load(), discordHits.Load(), teamsHits.Load(), smsHits.Load(), webhookHits.Load())
	}

	// Vérifier la signature HMAC-SHA256 du Webhook
	mac := hmac.New(sha256.New, []byte(webhookSecret))
	mac.Write([]byte(gotWebhookBody))
	expectedSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if gotSignature != expectedSig {
		t.Fatalf("expected HMAC signature %s, got %s", expectedSig, gotSignature)
	}
}

type spyNotifier struct {
	name  string
	count atomic.Int32
}

func (s *spyNotifier) Name() string { return s.name }
func (s *spyNotifier) Send(_ context.Context, _ AlertEvent) error {
	s.count.Add(1)
	return nil
}

func TestDispatcher_SeverityFilterAndAntiStormCooldown(t *testing.T) {
	spy := &spyNotifier{name: "spy"}
	now := time.Now()
	disp := NewDispatcher([]Notifier{spy}, SeverityHigh, 60*time.Second)
	disp.nowFunc = func() time.Time { return now }
	defer disp.Close()

	// 1. Sévérité MEDIUM filtrée sous le seuil HIGH
	if disp.Dispatch(AlertEvent{Source: "INGRESS_WAF", Severity: SeverityMedium, ThreatType: "MINOR"}) {
		t.Fatal("expected MEDIUM alert to be filtered out when minSeverity=HIGH")
	}

	// 2. Première alerte CRITICAL acceptée
	crit := AlertEvent{Source: "EGRESS_DNS", Severity: SeverityCritical, ThreatType: "C2_KNOWN_THREAT_CTI", ClientIP: "172.18.0.5", Target: "evil.top"}
	if !disp.Dispatch(crit) {
		t.Fatal("expected first CRITICAL alert to be dispatched")
	}

	// 3. Même alerte dans la fenêtre de cooldown (60s) -> dédupliquée (anti-tempête)
	if disp.Dispatch(crit) {
		t.Fatal("expected duplicate alert within cooldown to be suppressed")
	}

	// 4. Après expiration du cooldown -> autorisée à nouveau
	now = now.Add(61 * time.Second)
	if !disp.Dispatch(crit) {
		t.Fatal("expected alert after cooldown expiry to be dispatched")
	}

	time.Sleep(50 * time.Millisecond)
	if spy.count.Load() != 2 {
		t.Fatalf("expected 2 delivered alerts, got %d", spy.count.Load())
	}
}

func TestSMSNotifier_TwilioAndFreeMobile(t *testing.T) {
	var gotAuth, gotForm string
	twilioSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		b, _ := io.ReadAll(r.Body)
		gotForm = string(b)
		w.WriteHeader(http.StatusCreated)
	}))
	defer twilioSrv.Close()

	tw := NewSMSNotifier("twilio", twilioSrv.URL, "AC123", "tok456", "+33100000000", "+33611111111")
	if err := tw.Send(context.Background(), AlertEvent{Severity: SeverityCritical, ThreatType: "RCE", Action: "BLOCK", Summary: "Test"}); err != nil {
		t.Fatalf("twilio send failed: %v", err)
	}
	if !strings.HasPrefix(gotAuth, "Basic ") || !strings.Contains(gotForm, "Body=") {
		t.Fatalf("unexpected twilio request auth=%q form=%q", gotAuth, gotForm)
	}
}
