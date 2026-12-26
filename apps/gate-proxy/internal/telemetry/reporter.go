package telemetry

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/aivo-labs/aegis/gate-proxy/internal/domain"
)

// Reporter définit le contrat d'envoi asynchrone de télémétrie Ingress vers le Backend Go.
type Reporter interface {
	Send(payload domain.IngressTelemetryPayload)
}

// HTTPReporter envoie la télémétrie en arrière-plan avec timeout strict de 2.5s.
type HTTPReporter struct {
	telemetryURL string
	client       *http.Client
}

// NewHTTPReporter initialise un reporter HTTP tolérant aux pannes réseau.
func NewHTTPReporter(telemetryURL string) *HTTPReporter {
	return &HTTPReporter{
		telemetryURL: telemetryURL,
		client:       &http.Client{Timeout: 2500 * time.Millisecond},
	}
}

// Send poste la télémétrie de manière non bloquante dans une goroutine dédiée.
func (r *HTTPReporter) Send(payload domain.IngressTelemetryPayload) {
	if r == nil || r.telemetryURL == "" {
		return
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2500*time.Millisecond)
		defer cancel()

		req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.telemetryURL, bytes.NewReader(body))
		if err != nil {
			return
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Aegis-Internal", "PEP-Ingress")

		resp, err := r.client.Do(req)
		if err == nil && resp != nil {
			_ = resp.Body.Close()
		}
	}()
}
