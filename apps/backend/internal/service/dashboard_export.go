package service

import (
	"encoding/csv"
	"fmt"
	"io"
	"strconv"
)

func (s *DashboardService) ExportEnergyCSV(w io.Writer, timeRange, fromDate, toDate, month, year, nodeID, namespace string) error {
	telemetry, err := s.GetEnergyTelemetry(timeRange, fromDate, toDate, month, year, nodeID, namespace)
	if err != nil {
		return err
	}

	summary, _ := telemetry["summary"].(map[string]any)
	timeWindow, _ := telemetry["time_window"].(map[string]any)
	timeseries, _ := telemetry["timeseries"].([]EnergyTimePoint)

	fromStr := ""
	toStr := ""
	if timeWindow != nil {
		fromStr, _ = timeWindow["from"].(string)
		toStr, _ = timeWindow["to"].(string)
	}

	totalKwh := 0.0
	totalJoules := 0.0
	totalCarbonGco2 := 0.0
	totalCarbonKg := 0.0
	waterUsageLiters := 0.0
	avgWatts := 0.0
	avgCpuPct := 0.0
	if summary != nil {
		totalKwh, _ = summary["total_kwh"].(float64)
		totalJoules, _ = summary["total_joules"].(float64)
		totalCarbonGco2, _ = summary["total_carbon_gco2"].(float64)
		totalCarbonKg, _ = summary["total_carbon_kg"].(float64)
		waterUsageLiters, _ = summary["water_usage_liters"].(float64)
		avgWatts, _ = summary["avg_watts"].(float64)
		avgCpuPct, _ = summary["avg_cpu_load_pct"].(float64)
	}

	periodLabel := timeRange
	if month != "" {
		periodLabel = fmt.Sprintf("Mois de %s", month)
	} else if year != "" {
		periodLabel = fmt.Sprintf("Annee %s", year)
	} else if timeRange == "custom" {
		periodLabel = fmt.Sprintf("Personnalise (du %s au %s)", fromDate, toDate)
	}

	nodeLabel := "Cluster Global (Tous les serveurs)"
	if nodeID != "" && nodeID != "all" {
		nodeLabel = nodeID
	}
	nsLabel := "Tous les namespaces"
	if namespace != "" && namespace != "all" {
		nsLabel = namespace
	}

	cw := csv.NewWriter(w)
	// Métadonnées RSE / CSRD officielles d'audit
	_ = cw.Write([]string{"# RAPPORT D'AUDIT RSE & BILAN CARBONE GREENOPS - AEGIS ZERO-TRUST SHIELD"})
	_ = cw.Write([]string{fmt.Sprintf("# Periode: %s | De: %s A: %s", periodLabel, fromStr, toStr)})
	_ = cw.Write([]string{fmt.Sprintf("# Perimetre: Serveur [%s] | Namespace [%s] | PUE Datacenter: 1.15", nodeLabel, nsLabel)})
	_ = cw.Write([]string{fmt.Sprintf("# Energie Totale: %.4f kWh (%.2f Joules) | Puissance Moyenne: %.2f W | CPU Moyen: %.1f %%", totalKwh, totalJoules, avgWatts, avgCpuPct)})
	_ = cw.Write([]string{fmt.Sprintf("# Empreinte Carbone: %.2f gCO2eq (%.4f kg CO2eq) | Facteur: 52 gCO2eq/kWh (Reseau FR RTE / GHG Scope 2)", totalCarbonGco2, totalCarbonKg)})
	_ = cw.Write([]string{fmt.Sprintf("# Empreinte Hydrique: %.3f Litres H2O | Facteur: 1.50 L/kWh (Standard Boavizta & ADEME)", waterUsageLiters)})
	_ = cw.Write([]string{"# Sondes: Registres Intel/AMD RAPL MSR via Scaphandre v4.3.0 | Conformite: Directive CSRD / EFRAG VS / RGESN 2024"})
	_ = cw.Write([]string{"#"})
	_ = cw.Write([]string{"timestamp", "time_label", "total_power_watts", "cpu_power_watts", "ram_power_watts", "cpu_utilization_pct", "carbon_gco2_equiv", "water_consumption_cl"})

	for _, pt := range timeseries {
		_ = cw.Write([]string{
			pt.Timestamp,
			pt.Time,
			strconv.FormatFloat(pt.Watts, 'f', 2, 64),
			strconv.FormatFloat(pt.CpuWatts, 'f', 2, 64),
			strconv.FormatFloat(pt.RamWatts, 'f', 2, 64),
			strconv.FormatFloat(pt.CpuLoadPct, 'f', 1, 64),
			strconv.FormatFloat(pt.CarbonGco2, 'f', 3, 64),
			strconv.FormatFloat(pt.WaterCl, 'f', 2, 64),
		})
	}

	cw.Flush()
	return nil
}

