package handlers

import (
	"net/http"
	"time"

	"github.com/aivo-labs/aegis/backend/internal/httputil"
	"github.com/aivo-labs/aegis/backend/internal/notify"
)

// NotificationsHandler expose le statut et le déclenchement de test des canaux de notification temps réel.
type NotificationsHandler struct {
	dispatcher *notify.Dispatcher
}

func NewNotificationsHandler(dispatcher *notify.Dispatcher) *NotificationsHandler {
	return &NotificationsHandler{dispatcher: dispatcher}
}

// Status retourne les canaux actifs, le seuil de sévérité et le cooldown sans exposer aucun secret.
func (h *NotificationsHandler) Status(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	providers := []string{}
	minSeverity := notify.SeverityHigh
	cooldownSec := 60
	if h.dispatcher != nil {
		providers = h.dispatcher.ActiveProviders()
		minSeverity = h.dispatcher.MinSeverity()
		cooldownSec = h.dispatcher.CooldownSeconds()
	}

	httputil.WriteJSON(w, http.StatusOK, map[string]any{
		"status":           "ok",
		"enabled":          len(providers) > 0,
		"active_providers": providers,
		"min_severity":     minSeverity,
		"cooldown_seconds": cooldownSec,
		"supported_channels": []string{
			"slack", "discord", "teams", "email", "sms", "webhook",
		},
	})
}

// Test envoie une alerte de validation synchrone vers tous les canaux actifs et renvoie le résultat par canal.
func (h *NotificationsHandler) Test(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.Method != http.MethodPost {
		httputil.WriteJSON(w, http.StatusMethodNotAllowed, map[string]any{"status": "error", "error": "POST required"})
		return
	}
	if h.dispatcher == nil || len(h.dispatcher.ActiveProviders()) == 0 {
		httputil.WriteJSON(w, http.StatusOK, map[string]any{
			"status":  "no_providers_configured",
			"message": "Aucun canal configuré. Définir AEGIS_NOTIFY_PROVIDERS (ex: slack,email,discord,teams,sms,webhook).",
		})
		return
	}

	alert := notify.AlertEvent{
		ID:         "test-" + time.Now().UTC().Format("20060102150405"),
		Source:     "TEST",
		Severity:   notify.SeverityHigh,
		Title:      "Test de notification temps réel Aegis SOC",
		Summary:    "Vérification manuelle de la chaîne d'alerting multi-canaux Aegis.",
		ThreatType: "NOTIFICATION_TEST",
		ClientIP:   "127.0.0.1",
		Target:     "/api/v1/notifications/test",
		Action:     "TEST",
		Timestamp:  time.Now().UTC(),
	}

	errs := h.dispatcher.SendSync(r.Context(), alert)
	results := make(map[string]string, len(errs))
	allOK := true
	for name, err := range errs {
		if err != nil {
			results[name] = "error: " + err.Error()
			allOK = false
		} else {
			results[name] = "ok"
		}
	}

	statusStr := "sent"
	if !allOK {
		statusStr = "partial_error"
	}
	httputil.WriteJSON(w, http.StatusOK, map[string]any{
		"status":  statusStr,
		"results": results,
	})
}
