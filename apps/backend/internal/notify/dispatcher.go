package notify

import (
	"context"
	"log"
	"sync"
	"time"
)

// Dispatcher orchestre la diffusion asynchrone multi-canaux (fan-out) avec filtrage par sévérité,
// déduplication anti-tempête (cooldown) et retries bornés.
type Dispatcher struct {
	notifiers   []Notifier
	minSeverity Severity
	cooldown    time.Duration
	nowFunc     func() time.Time

	mu       sync.Mutex
	lastSent map[string]time.Time

	queue  chan AlertEvent
	stopCh chan struct{}
	wg     sync.WaitGroup
}

// NewDispatcher crée un dispatcher asynchrone avec une file bornée de 128 événements.
func NewDispatcher(notifiers []Notifier, minSeverity Severity, cooldown time.Duration) *Dispatcher {
	if minSeverity == "" {
		minSeverity = SeverityHigh
	}
	d := &Dispatcher{
		notifiers:   notifiers,
		minSeverity: minSeverity,
		cooldown:    cooldown,
		nowFunc:     time.Now,
		lastSent:    make(map[string]time.Time),
		queue:       make(chan AlertEvent, 128),
		stopCh:      make(chan struct{}),
	}
	if len(notifiers) > 0 {
		d.wg.Add(1)
		go d.worker()
	}
	return d
}

// Dispatch enfile une alerte de façon non bloquante après filtrage sévérité et cooldown anti-tempête.
func (d *Dispatcher) Dispatch(alert AlertEvent) bool {
	if d == nil || len(d.notifiers) == 0 {
		return false
	}
	if alert.Severity.Rank() < d.minSeverity.Rank() {
		return false
	}
	if alert.Timestamp.IsZero() {
		alert.Timestamp = d.nowFunc().UTC()
	}
	if !d.allowByCooldown(alert.DedupKey()) {
		return false
	}

	select {
	case d.queue <- alert:
		return true
	default:
		// File saturée : ne jamais bloquer le chemin d'ingestion télémétrie
		return false
	}
}

// SendSync diffuse immédiatement une alerte vers tous les canaux configurés et retourne les erreurs par canal
// (utilisé par l'endpoint POST /api/v1/notifications/test).
func (d *Dispatcher) SendSync(ctx context.Context, alert AlertEvent) map[string]error {
	results := make(map[string]error, len(d.notifiers))
	if d == nil || len(d.notifiers) == 0 {
		return results
	}
	if alert.Timestamp.IsZero() {
		alert.Timestamp = d.nowFunc().UTC()
	}

	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, n := range d.notifiers {
		wg.Add(1)
		go func(notifier Notifier) {
			defer wg.Done()
			err := sendWithRetry(ctx, notifier, alert, 1)
			mu.Lock()
			results[notifier.Name()] = err
			mu.Unlock()
		}(n)
	}
	wg.Wait()
	return results
}

// ActiveProviders retourne la liste des noms de canaux actifs.
func (d *Dispatcher) ActiveProviders() []string {
	if d == nil {
		return []string{}
	}
	names := make([]string, 0, len(d.notifiers))
	for _, n := range d.notifiers {
		names = append(names, n.Name())
	}
	return names
}

// MinSeverity retourne le seuil minimal configuré.
func (d *Dispatcher) MinSeverity() Severity {
	if d == nil {
		return SeverityHigh
	}
	return d.minSeverity
}

// CooldownSeconds retourne la durée du cooldown anti-tempête en secondes.
func (d *Dispatcher) CooldownSeconds() int {
	if d == nil {
		return 0
	}
	return int(d.cooldown.Seconds())
}

// Close arrête proprement le worker asynchrone.
func (d *Dispatcher) Close() {
	if d == nil || len(d.notifiers) == 0 {
		return
	}
	close(d.stopCh)
	d.wg.Wait()
}

func (d *Dispatcher) allowByCooldown(key string) bool {
	if d.cooldown <= 0 {
		return true
	}
	now := d.nowFunc()
	d.mu.Lock()
	defer d.mu.Unlock()

	if prev, exists := d.lastSent[key]; exists && now.Sub(prev) < d.cooldown {
		return false
	}
	d.lastSent[key] = now

	// Nettoyage opportuniste si la map dépasse 1024 entrées
	if len(d.lastSent) > 1024 {
		for k, ts := range d.lastSent {
			if now.Sub(ts) >= d.cooldown {
				delete(d.lastSent, k)
			}
		}
	}
	return true
}

func (d *Dispatcher) worker() {
	defer d.wg.Done()
	for {
		select {
		case alert := <-d.queue:
			ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
			for _, n := range d.notifiers {
				if err := sendWithRetry(ctx, n, alert, 2); err != nil {
					log.Printf("⚠️ [Aegis Notify] Canal '%s' échoué pour %s (%s): %v", n.Name(), alert.ThreatType, alert.ClientIP, err)
				}
			}
			cancel()
		case <-d.stopCh:
			return
		}
	}
}

func sendWithRetry(ctx context.Context, n Notifier, alert AlertEvent, maxRetries int) error {
	var err error
	for attempt := 0; attempt <= maxRetries; attempt++ {
		err = n.Send(ctx, alert)
		if err == nil {
			return nil
		}
		if attempt < maxRetries {
			backoff := time.Duration(150*(attempt+1)) * time.Millisecond
			select {
			case <-time.After(backoff):
			case <-ctx.Done():
				return ctx.Err()
			}
		}
	}
	return err
}
