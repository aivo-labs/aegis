package notify

import "context"

// Notifier définit le contrat minimal (Strategy / ISP) d'un canal de notification temps réel.
// Ajouter un nouveau canal (PagerDuty, Telegram, Mattermost, Opsgenie...) se fait sans modifier le Dispatcher.
type Notifier interface {
	Name() string
	Send(ctx context.Context, alert AlertEvent) error
}
