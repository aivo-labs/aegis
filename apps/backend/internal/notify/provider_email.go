package notify

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/smtp"
	"strings"
	"time"
)

// EmailNotifier envoie des alertes temps réel via SMTP / STARTTLS (stdlib Go net/smtp).
type EmailNotifier struct {
	host     string
	port     int
	user     string
	password string
	from     string
	to       []string
}

func NewEmailNotifier(host string, port int, user, password, from string, to []string) *EmailNotifier {
	if port <= 0 {
		port = 587
	}
	return &EmailNotifier{
		host:     host,
		port:     port,
		user:     user,
		password: password,
		from:     from,
		to:       to,
	}
}

func (e *EmailNotifier) Name() string { return "email" }

func (e *EmailNotifier) Send(ctx context.Context, alert AlertEvent) error {
	addr := fmt.Sprintf("%s:%d", e.host, e.port)
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return fmt.Errorf("smtp dial %s: %w", addr, err)
	}

	client, err := smtp.NewClient(conn, e.host)
	if err != nil {
		_ = conn.Close()
		return err
	}
	defer client.Close()

	if ok, _ := client.Extension("STARTTLS"); ok {
		tlsCfg := &tls.Config{ServerName: e.host, MinVersion: tls.VersionTLS12}
		if err := client.StartTLS(tlsCfg); err != nil {
			return fmt.Errorf("smtp starttls: %w", err)
		}
	}

	if e.user != "" && e.password != "" {
		auth := smtp.PlainAuth("", e.user, e.password, e.host)
		if err := client.Auth(auth); err != nil {
			return fmt.Errorf("smtp auth: %w", err)
		}
	}

	if err := client.Mail(e.from); err != nil {
		return err
	}
	for _, rcpt := range e.to {
		if err := client.Rcpt(rcpt); err != nil {
			return err
		}
	}

	wc, err := client.Data()
	if err != nil {
		return err
	}

	subject := fmt.Sprintf("[Aegis SOC %s] %s (%s)", alert.Severity, alert.Title, alert.ThreatType)
	body := fmt.Sprintf(
		"From: %s\r\nTo: %s\r\nSubject: %s\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n"+
			"Aegis Sovereign SOC — Alerte Temps Réel\r\n"+
			"=======================================\r\n"+
			"Sévérité : %s\r\n"+
			"Source   : %s\r\n"+
			"Menace   : %s\r\n"+
			"Action   : %s\r\n"+
			"IP Client: %s\r\n"+
			"Cible    : %s\r\n"+
			"Date UTC : %s\r\n\r\n"+
			"Détails  : %s\r\n",
		e.from,
		strings.Join(e.to, ", "),
		subject,
		alert.Severity,
		alert.Source,
		alert.ThreatType,
		defaultDash(alert.Action),
		defaultDash(alert.ClientIP),
		defaultDash(alert.Target),
		alert.Timestamp.UTC().Format(time.RFC3339),
		alert.Summary,
	)

	if _, err := wc.Write([]byte(body)); err != nil {
		_ = wc.Close()
		return err
	}
	if err := wc.Close(); err != nil {
		return err
	}
	return client.Quit()
}
