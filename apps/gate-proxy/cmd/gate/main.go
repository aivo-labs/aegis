package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/aivo-labs/aegis/gate-proxy/internal/bff"
	"github.com/aivo-labs/aegis/gate-proxy/internal/config"
	"github.com/aivo-labs/aegis/gate-proxy/internal/domain"
	"github.com/aivo-labs/aegis/gate-proxy/internal/proxy"
	"github.com/aivo-labs/aegis/gate-proxy/internal/quarantine"
	"github.com/aivo-labs/aegis/gate-proxy/internal/telemetry"
	"github.com/aivo-labs/aegis/gate-proxy/internal/transport"
	"github.com/aivo-labs/aegis/gate-proxy/internal/waf"
)

func main() {
	cfg := config.LoadFromEnv()

	corazaEngine, err := waf.NewCorazaEngine(cfg.WafParanoiaLevel, cfg.RestAPIHosts...)
	if err != nil {
		log.Fatalf("❌ [Aegis Gate PEP] Échec d'initialisation de Coraza WAF (OWASP CRS v4) : %v", err)
	}
	log.Printf("🛡️ [Aegis Gate PEP — Go Natif] Coraza WAF v3 + OWASP CRS v4 initialisés (Paranoia Level=%d, REST Hosts=%v)", cfg.WafParanoiaLevel, cfg.RestAPIHosts)

	ipReputation := quarantine.NewIPReputationManager(cfg.ExemptIPs)
	ipReputation.Unban("127.0.0.1")

	state := domain.NewGateState(
		cfg.DefaultProtectionEnabled,
		cfg.DefaultMaxPayloadBytes,
		cfg.DefaultStealthBlock,
		cfg.DefaultTarpitEnabled,
		cfg.DefaultCanaryHoneypot,
	)

	inspector := waf.NewCompositeInspector(corazaEngine, ipReputation, state.MaxPayloadBytes).WithRestAPIHosts(cfg.RestAPIHosts)
	reporter := telemetry.NewHTTPReporter(cfg.TelemetryURL)
	forwarder := proxy.NewHTTPForwarder()
	ipResolver := proxy.NewClientIPResolver(cfg.TrustedProxies)
	authHandler := bff.NewAuthHandler(cfg)

	gateHandler := transport.NewGateServer(
		cfg,
		inspector,
		ipReputation,
		reporter,
		forwarder,
		ipResolver,
		state,
		authHandler,
	)

	srv := &http.Server{
		Addr:              fmt.Sprintf(":%d", cfg.Port),
		Handler:           gateHandler,
		ReadHeaderTimeout: 5 * time.Second,
	}

	// Synchronisation périodique avec le Control Plane Aegis (/api/v1/protection/status)
	stopSync := make(chan struct{})
	go runControlPlaneSyncLoop(cfg, state, ipReputation, stopSync)

	errCh := make(chan error, 1)
	go func() {
		log.Printf("🚀 [Aegis Gate PEP — Go Natif] En écoute sur :%d (Mode=%s, Protection=%v, MaxPayload=%dB)",
			cfg.Port, cfg.NodeMode, cfg.DefaultProtectionEnabled, cfg.DefaultMaxPayloadBytes)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			errCh <- err
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	select {
	case sig := <-sigCh:
		log.Printf("🛑 [Aegis Gate PEP] Signal %s reçu — arrêt gracieux...", sig)
	case err := <-errCh:
		log.Printf("❌ [Aegis Gate PEP] Erreur fatale : %v", err)
	}

	close(stopSync)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(ctx)
}

func runControlPlaneSyncLoop(cfg config.Config, state *domain.GateState, ipRep quarantine.Manager, stopCh <-chan struct{}) {
	client := &http.Client{Timeout: 2500 * time.Millisecond}
	syncOnce := func() {
		req, err := http.NewRequest(http.MethodGet, cfg.BackendURL+"/api/v1/protection/status", nil)
		if err != nil {
			return
		}
		req.Header.Set("Accept", "application/json")
		nodeName := cfg.NodeHostname
		if nodeName == "" {
			nodeName = "aegis-gate-proxy"
		}
		req.Header.Set("X-Aegis-Node", nodeName)

		resp, err := client.Do(req)
		if err != nil || resp == nil {
			return
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return
		}

		var payload struct {
			ProtectionEnabled *bool `json:"protection_enabled"`
			MaxPayloadBytes   *int  `json:"max_payload_bytes"`
			BannedIPs         []any `json:"banned_ips"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
			return
		}

		if payload.ProtectionEnabled != nil {
			prev := state.ProtectionEnabled()
			next := *payload.ProtectionEnabled
			state.SetProtectionEnabled(next)
			if prev != next && cfg.EgressGatewayURL != "" {
				body, _ := json.Marshal(map[string]bool{"protection_enabled": next})
				_, _ = client.Post(strings.TrimSuffix(cfg.EgressGatewayURL, "/")+"/mode", "application/json", bytes.NewReader(body))
			}
		}
		if payload.MaxPayloadBytes != nil && *payload.MaxPayloadBytes >= 256 {
			state.SetMaxPayloadBytes(*payload.MaxPayloadBytes)
		}
		if payload.BannedIPs != nil {
			ips := make([]string, 0, len(payload.BannedIPs))
			for _, item := range payload.BannedIPs {
				switch v := item.(type) {
				case string:
					if strings.TrimSpace(v) != "" {
						ips = append(ips, strings.TrimSpace(v))
					}
				case map[string]any:
					if ipStr, ok := v["ip"].(string); ok && strings.TrimSpace(ipStr) != "" {
						ips = append(ips, strings.TrimSpace(ipStr))
					}
				}
			}
			ipRep.SetAll(ips)
		}
	}

	// Première sync après 2 secondes, puis toutes les 10 secondes
	select {
	case <-time.After(2 * time.Second):
		syncOnce()
	case <-stopCh:
		return
	}

	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			syncOnce()
		case <-stopCh:
			return
		}
	}
}
