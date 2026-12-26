package bff

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestSession_SealUnsealAndContextBinding(t *testing.T) {
	secret := "test_sovereign_secret_key_for_unit_tests_32bytes!"
	ctx := &ClientContext{
		UserAgent: "Mozilla/5.0 (X11; Linux x86_64)",
		ClientIP:  "194.200.5.42",
	}

	session := UserSession{
		ID:        "usr_admin_1",
		Name:      "Admin SOC",
		Email:     "admin@aivo.fr",
		Role:      "admin",
		TenantID:  "tenant-1",
		Exp:       time.Now().Add(time.Hour).UnixMilli(),
		CreatedAt: time.Now().UnixMilli(),
		CtxHash:   ComputeClientContextHash(ctx.UserAgent, ctx.ClientIP),
	}

	sealed, err := SealSession(session, secret)
	if err != nil || sealed == "" {
		t.Fatalf("SealSession failed: %v", err)
	}

	// Déchiffrement valide
	unsealed := UnsealSession(sealed, secret)
	if unsealed == nil || unsealed.Email != "admin@aivo.fr" || unsealed.Role != "admin" {
		t.Fatalf("unexpected unsealed session: %+v", unsealed)
	}

	// Context-Binding valide pour la même /24 et même UA
	if !VerifySessionContext(unsealed, &ClientContext{UserAgent: ctx.UserAgent, ClientIP: "194.200.5.99"}) {
		t.Fatal("expected same /24 subnet and UA to pass context binding")
	}

	// Rejeu depuis un autre sous-réseau ou UA différent rejeté
	if VerifySessionContext(unsealed, &ClientContext{UserAgent: "curl/8.5.0", ClientIP: "194.200.5.42"}) {
		t.Fatal("expected different UA to fail context binding")
	}
	if VerifySessionContext(unsealed, &ClientContext{UserAgent: ctx.UserAgent, ClientIP: "185.220.101.5"}) {
		t.Fatal("expected different /24 subnet to fail context binding")
	}

	// Altération du cookie rejetée
	if UnsealSession(sealed+"tampered", secret) != nil {
		t.Fatal("expected tampered cookie to fail GCM auth")
	}

	// Extraction depuis une requête HTTP
	req := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
	req.AddCookie(&http.Cookie{Name: FallbackCookieName, Value: sealed})
	if extracted := ExtractSessionFromRequest(req, secret, ctx); extracted == nil {
		t.Fatal("expected ExtractSessionFromRequest to succeed")
	}
}
