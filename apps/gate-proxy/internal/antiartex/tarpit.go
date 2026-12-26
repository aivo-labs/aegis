package antiartex

import (
	"context"
	"sync/atomic"
	"time"
)

const MaxConcurrentTarpit int32 = 50

// TarpitScheduler applique un ralentissement adaptatif borné pour épuiser les agents IA
// sans risquer d'auto-DoS (plafonné à MaxConcurrentTarpit connexions simultanées).
type TarpitScheduler struct {
	active atomic.Int32
}

// NewTarpitScheduler crée un ordonnanceur Tarpit borné.
func NewTarpitScheduler() *TarpitScheduler {
	return &TarpitScheduler{}
}

// Wait attend delayMs millisecondes ou retourne immédiatement si le plafond est atteint ou si le client ferme la connexion.
func (t *TarpitScheduler) Wait(ctx context.Context, delayMs int) bool {
	if delayMs <= 0 {
		return true
	}
	if t.active.Add(1) > MaxConcurrentTarpit {
		t.active.Add(-1)
		return true
	}
	defer t.active.Add(-1)

	timer := time.NewTimer(time.Duration(delayMs) * time.Millisecond)
	defer timer.Stop()

	select {
	case <-timer.C:
		return true
	case <-ctx.Done():
		return false
	}
}

// ActiveCount retourne le nombre de connexions actuellement retenues en Tarpit.
func (t *TarpitScheduler) ActiveCount() int32 {
	return t.active.Load()
}
