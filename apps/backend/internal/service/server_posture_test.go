package service

import (
	"strings"
	"testing"

	"github.com/aivo-labs/aegis/backend/internal/database"
	"github.com/aivo-labs/aegis/backend/internal/domain"
)

// mockStore implémente database.Store (prouve le respect du DIP sans connexion PostgreSQL).
type mockStore struct {
	executed []string
	rows     []database.PgRow
	row      database.PgRow
}

func (m *mockStore) Query(sqlQuery string) ([]database.PgRow, error) {
	m.executed = append(m.executed, sqlQuery)
	return m.rows, nil
}

func (m *mockStore) QueryRow(sqlQuery string) (database.PgRow, error) {
	m.executed = append(m.executed, sqlQuery)
	return m.row, nil
}

func (m *mockStore) Exec(sqlQuery string) error {
	m.executed = append(m.executed, sqlQuery)
	return nil
}

func TestCorrelateComponentsWithCVEs_KeycloakAndDistroFilter(t *testing.T) {
	components := []domain.DetectedComponent{
		{Name: "Keycloak", Category: "iam", Version: "26.0.0", Source: "process"},
		{Name: "Linux Kernel", Category: "kernel", Version: "7.2.11-arch1-1", Source: "procfs"},
	}

	catalog := []domain.CVEWarning{
		{
			ID:               "CVE-2026-127227",
			Component:        "Keycloak (CERTFR-2026-AVI-1744)",
			Title:            "Vulnérabilité dans Keycloak",
			Severity:         "CRITICAL",
			CVSS:             "9.8",
			AffectedVersions: "Keycloak versions antérieures à 26.8.3",
			PublishedAt:      "2026-12-17",
		},
		{
			ID:               "CERTFR-2026-AVI-1735",
			Component:        "Linux Kernel",
			Title:            "Multiples vulnérabilités dans le noyau Linux de Red Hat",
			Severity:         "CRITICAL",
			CVSS:             "9.0",
			AffectedVersions: "Red Hat Enterprise Linux 9",
			PublishedAt:      "2026-12-11",
		},
		{
			ID:               "CVE-2026-145930",
			Component:        "Kernel (CERTFR-2026-AVI-1746)",
			Title:            "Vulnérabilité dans le noyau Linux (DirtyWrap)",
			Severity:         "HIGH",
			CVSS:             "8.5",
			AffectedVersions: "Noyau Linux générique",
			PublishedAt:      "2026-12-18",
		},
	}

	updates := correlateComponentsWithCVEs(components, "Alpine Linux v3.24 (Kernel 7.2.11-arch1-1)", catalog)
	if len(updates) != 2 {
		t.Fatalf("Expected 2 updates (Keycloak + generic Kernel, excluding Red Hat), got %d: %+v", len(updates), updates)
	}
	if updates[0].CVEID != "CVE-2026-127227" || updates[0].Severity != "CRITICAL" {
		t.Errorf("Expected CRITICAL Keycloak CVE first, got %+v", updates[0])
	}
	if updates[1].CVEID != "CVE-2026-145930" {
		t.Errorf("Expected generic DirtyWrap kernel CVE second, got %+v", updates[1])
	}
}

func TestUpdateServerDomains_WithMockStore(t *testing.T) {
	store := &mockStore{}
	auditSvc := NewAuditService(store, "tenant-custom-42")

	cleaned, err := auditSvc.UpdateServerDomains("node-1", []string{"https://Aivo.fr/path", "aivo.fr", "aegis.aivo.fr"}, false)
	if err != nil {
		t.Fatalf("UpdateServerDomains failed: %v", err)
	}
	if len(cleaned) != 2 || cleaned[0] != "aivo.fr" || cleaned[1] != "aegis.aivo.fr" {
		t.Fatalf("Unexpected cleaned domains: %+v", cleaned)
	}
	if len(store.executed) != 1 || !strings.Contains(store.executed[0], "monitored_domains") {
		t.Errorf("Expected 1 UPDATE SQL on monitored_domains, got %+v", store.executed)
	}
}
