package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/aivo-labs/aegis/egress-gateway/internal/config"
	"github.com/aivo-labs/aegis/egress-gateway/internal/cti"
	aegisdns "github.com/aivo-labs/aegis/egress-gateway/internal/dns"
	"github.com/aivo-labs/aegis/egress-gateway/internal/engine"
	"github.com/aivo-labs/aegis/egress-gateway/internal/telemetry"
	"github.com/aivo-labs/aegis/egress-gateway/internal/transport"
)

func main() {
	dnsQuery := flag.String("dns-query", "", "Mode sonde CLI : interroge le serveur DNS local sur 127.0.0.1:<port> et affiche l'IPv4 répondue")
	dnsTarget := flag.String("dns-target", "127.0.0.1:5053", "Adresse UDP du serveur DNS cible pour --dns-query")
	flag.Parse()

	if fqdn := strings.TrimSpace(*dnsQuery); fqdn != "" {
		ip, err := aegisdns.QuerySingleA(*dnsTarget, fqdn)
		if err != nil {
			fmt.Fprintf(os.Stderr, "dns-query error: %v\n", err)
			os.Exit(1)
		}
		fmt.Println(ip)
		return
	}

	cfg := config.LoadFromEnv()

	ctiManager := cti.NewManager(nil)
	allowlist := engine.NewDnsToIpAllowlist(cfg.AllowlistTTL)
	systemOne := engine.NewSystemOneClient(cfg.SystemOneAPIURL, cfg.SystemOneModelName, cfg.SystemOneAPIKey, ctiManager)
	reporter := telemetry.NewHTTPReporter(cfg.GateAPIURL)
	evaluator := engine.NewEgressEvaluator(
		systemOne,
		reporter,
		ctiManager,
		allowlist,
		cfg.TenantID,
		cfg.ProtectionEnabled,
		cfg.AllowlistTTL,
	)

	upstreamResolver := aegisdns.NewUDPUpstreamResolver(cfg.UpstreamDNS)
	dnsHandler := aegisdns.NewSinkholeHandler(evaluator, upstreamResolver)
	udpServer := aegisdns.NewUDPServer(cfg.ListenPort, dnsHandler)
	httpServer := transport.NewHTTPServer(evaluator, cfg.ListenPort, cfg.SystemOneModelName)

	// Purge périodique de l'allowlist DNS-to-IP
	purgeTicker := time.NewTicker(30 * time.Second)
	defer purgeTicker.Stop()
	stopPurge := make(chan struct{})
	go func() {
		for {
			select {
			case <-purgeTicker.C:
				allowlist.PurgeExpired()
			case <-stopPurge:
				return
			}
		}
	}()

	errCh := make(chan error, 2)

	go func() {
		log.Printf("🛡️ [Aegis Egress Gateway — Go Natif] Serveur DNS Sinkhole UDP en écoute sur :%d (Upstream: %s)",
			cfg.ListenPort, strings.Join(cfg.UpstreamDNS, ", "))
		if err := udpServer.ListenAndServe(); err != nil {
			errCh <- fmt.Errorf("UDP DNS server: %w", err)
		}
	}()

	go func() {
		log.Printf("🚀 [Aegis Egress Gateway — Go Natif] Serveur HTTP Contrôle & API TCP en écoute sur :%d (Protection: %v)",
			cfg.ListenPort, cfg.ProtectionEnabled)
		if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			errCh <- fmt.Errorf("HTTP TCP server: %w", err)
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	select {
	case sig := <-sigCh:
		log.Printf("🛑 [Aegis Egress Gateway] Signal %s reçu — arrêt gracieux...", sig)
	case err := <-errCh:
		log.Printf("❌ [Aegis Egress Gateway] Erreur fatale : %v", err)
	}

	close(stopPurge)
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	_ = httpServer.Shutdown(shutdownCtx)
	_ = udpServer.ShutdownContext(shutdownCtx)
}
