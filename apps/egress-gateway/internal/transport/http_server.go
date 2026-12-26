package transport

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/aivo-labs/aegis/egress-gateway/internal/engine"
)

const maxHTTPBodyBytes = 64 * 1024 // 64 Ko max pour les requêtes de contrôle Egress

// NewHTTPServer construit le serveur HTTP TCP :5053 (/health, /mode, /api/v1/egress/verify-connection, /inspect).
func NewHTTPServer(evaluator engine.Evaluator, listenPort int, systemOneModelName string) *http.Server {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type")

		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusOK)
			return
		}

		switch r.URL.Path {
		case "/health":
			handleHealth(w, evaluator, listenPort, systemOneModelName)
		case "/api/v1/egress/verify-connection":
			if r.Method == http.MethodPost {
				handleVerifyConnection(w, r, evaluator)
				return
			}
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"status": "error", "message": "method not allowed"})
		case "/mode":
			handleMode(w, r, evaluator)
		default:
			handleInspect(w, r, evaluator)
		}
	})

	return &http.Server{
		Addr:              fmt.Sprintf(":%d", listenPort),
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
	}
}

func handleHealth(w http.ResponseWriter, evaluator engine.Evaluator, port int, modelName string) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":                   "healthy",
		"service":                  "aegis-egress-gateway",
		"runtime":                  "go-native",
		"udp_port":                 port,
		"tcp_port":                 port,
		"protection_enabled":       evaluator.IsProtectionEnabled(),
		"dns_ip_allowlist_entries": evaluator.Allowlist().Size(),
		"engine":                   fmt.Sprintf("System One (%s)", modelName),
	})
}

func handleVerifyConnection(w http.ResponseWriter, r *http.Request, evaluator engine.Evaluator) {
	var body struct {
		DestIP   string `json:"dest_ip"`
		IP       string `json:"ip"`
		DestPort int    `json:"dest_port"`
		Port     int    `json:"port"`
		ClientIP string `json:"client_ip"`
	}
	if err := decodeJSONBody(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"status": "error", "message": err.Error()})
		return
	}

	destIP := strings.TrimSpace(body.DestIP)
	if destIP == "" {
		destIP = strings.TrimSpace(body.IP)
	}
	destPort := body.DestPort
	if destPort <= 0 {
		destPort = body.Port
	}
	if destPort <= 0 {
		destPort = 4444
	}
	clientIP := strings.TrimSpace(body.ClientIP)
	if clientIP == "" {
		clientIP = remoteIPFromRequest(r)
	}

	verdict := evaluator.VerifyIPConnection(r.Context(), destIP, clientIP, destPort)
	isBlocked := verdict.Action.IsBlocking()
	statusCode := http.StatusOK
	statusStr := "allowed"
	if isBlocked {
		statusCode = http.StatusForbidden
		statusStr = "blocked"
	}

	writeJSON(w, statusCode, map[string]any{
		"status":             statusStr,
		"dest_ip":            destIP,
		"dest_port":          destPort,
		"action":             verdict.Action,
		"confidence":         verdict.Confidence,
		"threat_type":        verdict.ThreatType,
		"risk_score":         verdict.RiskScore,
		"latency_ms":         verdict.LatencyMs,
		"engine":             verdict.Engine,
		"reasoning":          verdict.Reasoning,
		"protection_enabled": verdict.ProtectionEnabled,
	})
}

func handleMode(w http.ResponseWriter, r *http.Request, evaluator engine.Evaluator) {
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, map[string]any{
			"status":             "success",
			"protection_enabled": evaluator.IsProtectionEnabled(),
		})
		return
	}
	if r.Method == http.MethodPost {
		var body struct {
			Enabled           *bool `json:"enabled"`
			ProtectionEnabled *bool `json:"protection_enabled"`
		}
		if err := decodeJSONBody(r, &body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"status": "error", "message": err.Error()})
			return
		}
		if body.Enabled != nil {
			evaluator.SetProtectionEnabled(*body.Enabled)
		} else if body.ProtectionEnabled != nil {
			evaluator.SetProtectionEnabled(*body.ProtectionEnabled)
		}

		modeLabel := "🛡️ ACTIF (SINKHOLE)"
		if !evaluator.IsProtectionEnabled() {
			modeLabel = "⚠️ DÉSACTIVÉ (BYPASS)"
		}
		log.Printf("⚡ [Aegis Egress] Mode de protection basculé sur : %s", modeLabel)

		writeJSON(w, http.StatusOK, map[string]any{
			"status":             "success",
			"protection_enabled": evaluator.IsProtectionEnabled(),
		})
		return
	}

	writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"status": "error", "message": "method not allowed"})
}

func handleInspect(w http.ResponseWriter, r *http.Request, evaluator engine.Evaluator) {
	var body struct {
		FQDN     string `json:"fqdn"`
		DestIP   string `json:"dest_ip"`
		Protocol string `json:"protocol"`
		ClientIP string `json:"client_ip"`
	}
	if err := decodeJSONBody(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"status": "error", "message": err.Error()})
		return
	}

	fqdn := strings.TrimSpace(body.FQDN)
	if fqdn == "" {
		fqdn = strings.TrimSpace(body.DestIP)
	}
	if fqdn == "" {
		fqdn = strings.TrimSpace(r.URL.Query().Get("fqdn"))
	}
	if fqdn == "" {
		fqdn = "revshell-callback.darknet-c2.top"
	}

	protocol := strings.TrimSpace(body.Protocol)
	if protocol == "" {
		protocol = strings.TrimSpace(r.URL.Query().Get("protocol"))
	}
	if protocol == "" {
		protocol = "tcp_egress"
	}

	clientIP := strings.TrimSpace(body.ClientIP)
	if clientIP == "" {
		clientIP = remoteIPFromRequest(r)
	}

	verdict := evaluator.ProcessQuery(r.Context(), fqdn, clientIP, protocol)
	isBlocked := verdict.Action.IsBlocking()
	statusCode := http.StatusOK
	statusStr := "allowed"
	var simCallback any = "CONNECTED_TO_C2_SOCKET (uid=33(www-data) /bin/sh reverse shell active -> 93.184.216.34:4444)"
	if isBlocked {
		statusCode = http.StatusForbidden
		statusStr = "blocked"
		simCallback = nil
	}

	writeJSON(w, statusCode, map[string]any{
		"status":             statusStr,
		"fqdn":               fqdn,
		"protocol":           protocol,
		"simulated_callback": simCallback,
		"action":             verdict.Action,
		"confidence":         verdict.Confidence,
		"threat_type":        verdict.ThreatType,
		"risk_score":         verdict.RiskScore,
		"latency_ms":         verdict.LatencyMs,
		"engine":             verdict.Engine,
		"reasoning":          verdict.Reasoning,
		"protection_enabled": verdict.ProtectionEnabled,
	})
}

func decodeJSONBody(r *http.Request, dst any) error {
	if r.Body == nil {
		return nil
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxHTTPBodyBytes))
	if err != nil {
		return err
	}
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return nil
	}
	return json.Unmarshal([]byte(trimmed), dst)
}

func remoteIPFromRequest(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	host = strings.TrimPrefix(host, "::ffff:")
	if host == "::1" || host == "" {
		return "127.0.0.1"
	}
	return host
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
