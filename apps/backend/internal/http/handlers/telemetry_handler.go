package handlers

import (
	"net/http"
	"strings"

	"github.com/aivo-labs/aegis/backend/internal/domain"
	"github.com/aivo-labs/aegis/backend/internal/httputil"
	"github.com/aivo-labs/aegis/backend/internal/service"
)

type TelemetryHandler struct {
	telemetryService *service.TelemetryService
}

func NewTelemetryHandler(telemetryService *service.TelemetryService) *TelemetryHandler {
	return &TelemetryHandler{telemetryService: telemetryService}
}

func (h *TelemetryHandler) IngestEnergy(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodOptions {
		httputil.WriteJSON(w, http.StatusNoContent, nil)
		return
	}
	body := httputil.ReadJSONBody(r)

	hostname := strings.TrimSpace(httputil.AsString(body, "hostname", ""))
	if hostname == "" {
		hostname = strings.TrimSpace(httputil.AsString(body, "server_id", "aegis-sovereign-node"))
	}
	if isHexContainerID(hostname) || hostname == "vps-main-01" {
		hostname = "aegis-sovereign-node"
	}

	defaultProvider := "ovhcloud"
	lowerHost := strings.ToLower(hostname)
	if strings.Contains(lowerHost, "gcp") || strings.Contains(lowerHost, "ctf") {
		defaultProvider = "google-cloud"
	} else if strings.Contains(lowerHost, "oci") || strings.Contains(lowerHost, "oracle") {
		defaultProvider = "oracle-cloud"
	}
	provider := httputil.AsString(body, "provider", defaultProvider)

	powerWatts := httputil.AsFloat(body, "power_watts", 0)
	cpuPower := httputil.AsFloat(body, "cpu_power_watts", 0)
	if cpuPower == 0 && powerWatts > 0 {
		cpuPower = powerWatts * 0.70
	}

	ramPower := httputil.AsFloat(body, "ram_power_watts", 0)
	if ramPower == 0 {
		ramPower = httputil.AsFloat(body, "memory_power_watts", 0)
	}
	if ramPower == 0 && powerWatts > 0 {
		ramPower = powerWatts * 0.30
	}

	energyJoules := httputil.AsFloat(body, "energy_consumed_joules", 0)
	if energyJoules == 0 {
		energyJoules = httputil.AsFloat(body, "energy_joules_delta", 0)
	}

	cpuUtil := httputil.AsFloat(body, "cpu_utilization_pct", 0)
	if cpuUtil == 0 {
		cpuUtil = httputil.AsFloat(body, "cpu_usage_percent", 0)
	}

	ipAddr := resolveRemoteIP(r, httputil.AsString(body, "ip_address", ""))

	var procs []domain.ProcessTelemetry
	if rawProcs, ok := body["processes"].([]any); ok && len(rawProcs) > 0 {
		limit := len(rawProcs)
		if limit > 60 {
			limit = 60
		}
		procs = make([]domain.ProcessTelemetry, 0, limit)
		for i := 0; i < limit; i++ {
			pm, ok := rawProcs[i].(map[string]any)
			if !ok {
				continue
			}
			procs = append(procs, domain.ProcessTelemetry{
				PID:        httputil.AsInt(pm, "pid", 0),
				Name:       httputil.AsString(pm, "name", "unknown"),
				Cmdline:    httputil.AsString(pm, "cmdline", ""),
				Namespace:  httputil.AsString(pm, "namespace", "host-system"),
				Service:    httputil.AsString(pm, "service", httputil.AsString(pm, "name", "unknown")),
				CPUPct:     httputil.AsFloat(pm, "cpu_pct", 0),
				MemoryMB:   httputil.AsFloat(pm, "memory_mb", 0),
				PowerWatts: httputil.AsFloat(pm, "power_watts", 0),
				SharePct:   httputil.AsFloat(pm, "share_pct", 0),
			})
		}
	}

	var hostInv *domain.HostInventory
	if rawInv, ok := body["host_inventory"].(map[string]any); ok {
		inv := &domain.HostInventory{
			KernelVersion: httputil.AsString(rawInv, "kernel_version", ""),
			OSName:        httputil.AsString(rawInv, "os_name", ""),
		}
		if rawComps, ok := rawInv["components"].([]any); ok {
			for _, rc := range rawComps {
				cm, ok := rc.(map[string]any)
				if !ok {
					continue
				}
				inv.Components = append(inv.Components, domain.DetectedComponent{
					Name:     httputil.AsString(cm, "name", ""),
					Category: httputil.AsString(cm, "category", "system"),
					Version:  httputil.AsString(cm, "version", "actif"),
					Source:   httputil.AsString(cm, "source", "agent"),
				})
			}
		}
		if inv.KernelVersion != "" || inv.OSName != "" || len(inv.Components) > 0 {
			hostInv = inv
		}
	}

	payload := domain.EnergyTelemetry{
		TenantID:             httputil.AsString(body, "tenant_id", ""),
		Hostname:             hostname,
		IPAddress:            ipAddr,
		Provider:             provider,
		CPUPowerWatts:        cpuPower,
		RAMPowerWatts:        ramPower,
		EnergyConsumedJoules: energyJoules,
		CPUUtilizationPct:    cpuUtil,
		MemoryUsedMB:         httputil.AsInt(body, "memory_used_mb", 0),
		Processes:            procs,
		HostInventory:        hostInv,
	}
	if err := h.telemetryService.IngestEnergy(payload); err != nil {
		httputil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	httputil.WriteJSON(w, http.StatusCreated, map[string]any{"status": "ingested", "type": "energy", "processes_count": len(procs)})
}

func (h *TelemetryHandler) IngestIngress(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodOptions {
		httputil.WriteJSON(w, http.StatusNoContent, nil)
		return
	}
	body := httputil.ReadJSONBody(r)
	meta, _ := body["metadata"].(map[string]any)

	payload := domain.IngressTelemetry{
		TenantID:           httputil.AsString(body, "tenant_id", ""),
		ClientIP:           resolveRemoteIP(r, httputil.AsString(body, "client_ip", "")),
		UserAgent:          httputil.AsString(body, "user_agent", ""),
		HTTPMethod:         httputil.AsString(body, "http_method", "GET"),
		RequestURI:         httputil.AsString(body, "request_uri", "/"),
		Decision:           httputil.AsString(body, "decision", "ALLOW"),
		HTTPStatusReturned: httputil.AsInt(body, "http_status_returned", 200),
		LatencyMs:          httputil.AsFloat(body, "latency_ms", 0.5),
		ThreatType:         httputil.AsString(body, "threat_type", ""),
		Metadata:           meta,
	}
	if err := h.telemetryService.IngestIngress(payload); err != nil {
		httputil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	httputil.WriteJSON(w, http.StatusCreated, map[string]any{"status": "ingested", "type": "ingress"})
}

func (h *TelemetryHandler) IngestEgress(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodOptions {
		httputil.WriteJSON(w, http.StatusNoContent, nil)
		return
	}
	body := httputil.ReadJSONBody(r)
	meta, _ := body["metadata"].(map[string]any)

	payload := domain.EgressTelemetry{
		TenantID:      httputil.AsString(body, "tenant_id", ""),
		ClientIP:      resolveRemoteIP(r, httputil.AsString(body, "client_ip", "")),
		FQDN:          httputil.AsString(body, "fqdn", "unknown.local"),
		DomainEntropy: httputil.AsFloat(body, "domain_entropy", 0),
		Action:        httputil.AsString(body, "action", "ALLOW"),
		ThreatType:    httputil.AsString(body, "threat_type", "CLEAN_EGRESS"),
		Confidence:    httputil.AsFloat(body, "confidence", 0.95),
		LatencyMs:     httputil.AsFloat(body, "latency_ms", 1.0),
		Metadata:      meta,
	}
	if err := h.telemetryService.IngestEgress(payload); err != nil {
		httputil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	httputil.WriteJSON(w, http.StatusCreated, map[string]any{"status": "ingested", "type": "egress"})
}

func resolveRemoteIP(r *http.Request, provided string) string {
	trimmed := strings.TrimSpace(provided)
	if trimmed != "" && trimmed != "127.0.0.1" && trimmed != "::1" {
		return trimmed
	}
	if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
		parts := strings.Split(xff, ",")
		if first := strings.TrimSpace(parts[0]); first != "" {
			return first
		}
	}
	if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
		return xri
	}
	remote := strings.TrimSpace(r.RemoteAddr)
	if idx := strings.LastIndex(remote, ":"); idx != -1 {
		remote = remote[:idx]
	}
	remote = strings.Trim(remote, "[]")
	if remote != "" {
		return remote
	}
	return "127.0.0.1"
}

func isHexContainerID(s string) bool {
	if len(s) != 12 {
		return false
	}
	for _, c := range s {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}
