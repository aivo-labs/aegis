package telemetry

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/aivo-labs/aegis/egress-gateway/internal/domain"
)

// Reporter définit le contrat d'envoi de la télémétrie Egress vers le Backend.
type Reporter interface {
	Send(ctx context.Context, payload domain.TelemetryPayload) bool
}

// HTTPReporter envoie la télémétrie Egress en JSON vers l'API Backend Go.
type HTTPReporter struct {
	gateAPIURL string
	httpClient *http.Client
}

// NewHTTPReporter initialise un reporter HTTP avec timeout borné.
func NewHTTPReporter(gateAPIURL string) *HTTPReporter {
	return &HTTPReporter{
		gateAPIURL: gateAPIURL,
		httpClient: &http.Client{Timeout: 2 * time.Second},
	}
}

// Send poste le payload de télémétrie de manière non bloquante côté appelant (via goroutine).
func (r *HTTPReporter) Send(ctx context.Context, payload domain.TelemetryPayload) bool {
	if r.gateAPIURL == "" {
		return false
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return false
	}

	reqCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, r.gateAPIURL, bytes.NewReader(body))
	if err != nil {
		return false
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := r.httpClient.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()

	return resp.StatusCode >= 200 && resp.StatusCode < 300
}
