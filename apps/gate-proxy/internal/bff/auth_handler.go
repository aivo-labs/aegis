package bff

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/aivo-labs/aegis/gate-proxy/internal/config"
)

type pendingPKCE struct {
	codeVerifier string
	createdAt    time.Time
}

// AuthHandler gère le Token Handler Pure BFF (/api/auth/*) et l'enrichissement d'en-têtes Backend.
type AuthHandler struct {
	cfg           config.Config
	mu            sync.Mutex
	pendingStates map[string]pendingPKCE
	httpClient    *http.Client
}

// NewAuthHandler crée un gestionnaire d'authentification Pure BFF.
func NewAuthHandler(cfg config.Config) *AuthHandler {
	return &AuthHandler{
		cfg:           cfg,
		pendingStates: make(map[string]pendingPKCE),
		httpClient:    &http.Client{Timeout: 8 * time.Second},
	}
}

func (h *AuthHandler) isOIDCActive() bool {
	return h.cfg.OIDC.IssuerURL != "" && h.cfg.OIDC.ClientID != ""
}

func (h *AuthHandler) authorizationEndpoint() string {
	if h.cfg.OIDC.AuthorizationEndpoint != "" {
		return h.cfg.OIDC.AuthorizationEndpoint
	}
	issuer := strings.TrimSuffix(h.cfg.OIDC.IssuerURL, "/")
	if strings.Contains(issuer, "/realms/") {
		return issuer + "/protocol/openid-connect/auth"
	}
	if strings.Contains(issuer, "okta.com") {
		return issuer + "/v1/authorize"
	}
	return issuer + "/authorize"
}

func (h *AuthHandler) tokenEndpoint() string {
	if h.cfg.OIDC.TokenEndpoint != "" {
		return h.cfg.OIDC.TokenEndpoint
	}
	issuer := strings.TrimSuffix(h.cfg.OIDC.IssuerURL, "/")
	if strings.Contains(issuer, "/realms/") {
		return issuer + "/protocol/openid-connect/token"
	}
	return issuer + "/token"
}

func (h *AuthHandler) endSessionEndpoint() string {
	if h.cfg.OIDC.EndSessionEndpoint != "" {
		return h.cfg.OIDC.EndSessionEndpoint
	}
	issuer := strings.TrimSuffix(h.cfg.OIDC.IssuerURL, "/")
	if strings.Contains(issuer, "/realms/") {
		return issuer + "/protocol/openid-connect/logout"
	}
	if strings.Contains(issuer, "okta.com") {
		return issuer + "/v1/logout"
	}
	return issuer + "/logout"
}

func (h *AuthHandler) isSecure(r *http.Request) bool {
	if strings.Contains(strings.ToLower(r.Header.Get("X-Forwarded-Proto")), "https") {
		return true
	}
	return r.TLS != nil
}

func (h *AuthHandler) publicOrigin(r *http.Request, isHTTPS bool) string {
	if h.cfg.OIDC.RedirectURI != "" {
		if u, err := url.Parse(h.cfg.OIDC.RedirectURI); err == nil && u.Scheme != "" && u.Host != "" {
			return u.Scheme + "://" + u.Host
		}
	}
	rawHost := r.Header.Get("X-Forwarded-Host")
	if rawHost == "" {
		rawHost = r.Host
	}
	if rawHost == "" {
		rawHost = "aegis.aivo.fr"
	}
	cleanHost := strings.SplitN(strings.TrimSpace(strings.SplitN(rawHost, ",", 2)[0]), ":", 2)[0]
	proto := "http"
	if isHTTPS {
		proto = "https"
	}
	return proto + "://" + cleanHost
}

func (h *AuthHandler) requestContext(r *http.Request) *ClientContext {
	clientIP := r.RemoteAddr
	if fwd := r.Header.Get("X-Forwarded-For"); fwd != "" {
		clientIP = strings.TrimSpace(strings.SplitN(fwd, ",", 2)[0])
	}
	ua := r.Header.Get("User-Agent")
	if ua == "" {
		ua = "unknown"
	}
	return &ClientContext{UserAgent: ua, ClientIP: clientIP}
}

// HandleAuthRequest intercepte et traite /api/auth/*. Retourne true si la requête a été consommée.
func (h *AuthHandler) HandleAuthRequest(w http.ResponseWriter, r *http.Request) bool {
	pathname := r.URL.Path
	if !strings.HasPrefix(pathname, "/api/auth/") {
		return false
	}

	isHTTPS := h.isSecure(r)

	switch pathname {
	case "/api/auth/config":
		if r.Method == http.MethodGet {
			w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
			var issuerVal, clientVal any
			if h.cfg.OIDC.IssuerURL != "" {
				issuerVal = h.cfg.OIDC.IssuerURL
			}
			if h.cfg.OIDC.ClientID != "" {
				clientVal = h.cfg.OIDC.ClientID
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"oidc_active": h.isOIDCActive(),
				"issuer_url":  issuerVal,
				"client_id":   clientVal,
			})
			return true
		}

	case "/api/auth/login":
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return true
		}
		if r.Method == http.MethodGet || r.Method == http.MethodPost {
			h.handleLogin(w, r, isHTTPS)
			return true
		}

	case "/api/auth/callback":
		if r.Method == http.MethodGet {
			h.handleCallback(w, r, isHTTPS)
			return true
		}

	case "/api/auth/me", "/api/auth/user":
		if r.Method == http.MethodGet {
			h.handleMe(w, r)
			return true
		}

	case "/api/auth/logout":
		if r.Method == http.MethodGet || r.Method == http.MethodPost {
			h.handleLogout(w, r, isHTTPS)
			return true
		}

	case "/api/auth/refresh":
		if r.Method == http.MethodPost {
			h.handleRefresh(w, r, isHTTPS)
			return true
		}
	}

	writeJSON(w, http.StatusNotFound, map[string]any{"error": "Not Found", "endpoint": pathname})
	return true
}

func (h *AuthHandler) handleLogin(w http.ResponseWriter, r *http.Request, isHTTPS bool) {
	if !h.isOIDCActive() {
		if !h.cfg.AllowDemoAuth {
			writeJSON(w, http.StatusForbidden, map[string]any{
				"ok":      false,
				"error":   "OIDC_NOT_CONFIGURED",
				"message": "Authentification OIDC requise (définir OIDC_ISSUER_URL ou AEGIS_ALLOW_DEMO_AUTH=true en environnement local uniquement).",
			})
			return
		}
		reqCtx := h.requestContext(r)
		nowMs := time.Now().UnixMilli()
		session := UserSession{
			ID:        "usr_sovereign_admin",
			Name:      "Administrateur SOC Souverain",
			Email:     "admin@aegis.local",
			Role:      "admin",
			TenantID:  h.cfg.TenantID,
			Exp:       nowMs + 86400_000,
			CreatedAt: nowMs,
			CtxHash:   ComputeClientContextHash(reqCtx.UserAgent, reqCtx.ClientIP),
		}
		sealed, err := SealSession(session, h.cfg.SessionSecret)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "SESSION_SEAL_FAILED"})
			return
		}
		w.Header().Set("Set-Cookie", SerializeSessionCookie(sealed, isHTTPS, 86400))
		if r.Method == http.MethodPost && strings.Contains(r.Header.Get("Accept"), "application/json") {
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "authenticated": true, "redirect": "/app/"})
			return
		}
		http.Redirect(w, r, "/app/", http.StatusFound)
		return
	}

	stateBytes := make([]byte, 16)
	_, _ = rand.Read(stateBytes)
	state := hex.EncodeToString(stateBytes)

	verifierBytes := make([]byte, 32)
	_, _ = rand.Read(verifierBytes)
	codeVerifier := base64.RawURLEncoding.EncodeToString(verifierBytes)
	challengeSum := sha256.Sum256([]byte(codeVerifier))
	codeChallenge := base64.RawURLEncoding.EncodeToString(challengeSum[:])

	now := time.Now()
	h.mu.Lock()
	h.pendingStates[state] = pendingPKCE{codeVerifier: codeVerifier, createdAt: now}
	for st, entry := range h.pendingStates {
		if now.Sub(entry.createdAt) > 10*time.Minute {
			delete(h.pendingStates, st)
		}
	}
	h.mu.Unlock()

	redirectURI := h.cfg.OIDC.RedirectURI
	if redirectURI == "" {
		redirectURI = h.publicOrigin(r, isHTTPS) + "/api/auth/callback"
	}

	authURL, err := url.Parse(h.authorizationEndpoint())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "INVALID_OIDC_ENDPOINT"})
		return
	}
	q := authURL.Query()
	q.Set("client_id", h.cfg.OIDC.ClientID)
	q.Set("redirect_uri", redirectURI)
	q.Set("response_type", "code")
	q.Set("scope", "openid email profile")
	q.Set("state", state)
	q.Set("code_challenge", codeChallenge)
	q.Set("code_challenge_method", "S256")
	authURL.RawQuery = q.Encode()

	if r.Method == http.MethodPost && strings.Contains(r.Header.Get("Accept"), "application/json") {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "redirect": authURL.String()})
		return
	}
	http.Redirect(w, r, authURL.String(), http.StatusFound)
}

func (h *AuthHandler) handleCallback(w http.ResponseWriter, r *http.Request, isHTTPS bool) {
	reqCtx := h.requestContext(r)
	ctxHash := ComputeClientContextHash(reqCtx.UserAgent, reqCtx.ClientIP)

	if h.cfg.OIDC.IssuerURL == "" {
		if !h.cfg.AllowDemoAuth {
			writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "OIDC_NOT_CONFIGURED"})
			return
		}
		nowMs := time.Now().UnixMilli()
		session := UserSession{
			ID:        "usr_sovereign_admin",
			Name:      "Administrateur SOC Souverain",
			Email:     "admin@aegis.local",
			Role:      "admin",
			TenantID:  h.cfg.TenantID,
			Exp:       nowMs + 86400_000,
			CreatedAt: nowMs,
			CtxHash:   ctxHash,
		}
		sealed, _ := SealSession(session, h.cfg.SessionSecret)
		w.Header().Set("Set-Cookie", SerializeSessionCookie(sealed, isHTTPS, 86400))
		http.Redirect(w, r, "/app/", http.StatusFound)
		return
	}

	code := r.URL.Query().Get("code")
	state := r.URL.Query().Get("state")

	h.mu.Lock()
	pending, exists := h.pendingStates[state]
	delete(h.pendingStates, state)
	h.mu.Unlock()

	if code == "" || state == "" || !exists || time.Since(pending.createdAt) > 10*time.Minute {
		writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "INVALID_OIDC_STATE_OR_CODE"})
		return
	}

	redirectURI := h.cfg.OIDC.RedirectURI
	if redirectURI == "" {
		redirectURI = h.publicOrigin(r, isHTTPS) + "/api/auth/callback"
	}

	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {redirectURI},
		"client_id":     {h.cfg.OIDC.ClientID},
		"code_verifier": {pending.codeVerifier},
	}
	if h.cfg.OIDC.ClientSecret != "" {
		form.Set("client_secret", h.cfg.OIDC.ClientSecret)
	}

	resp, err := h.httpClient.PostForm(h.tokenEndpoint(), form)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "error": "OIDC_PROVIDER_UNREACHABLE"})
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "OIDC_TOKEN_EXCHANGE_FAILED"})
		return
	}

	var tokens struct {
		IDToken     string `json:"id_token"`
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&tokens); err != nil || (tokens.IDToken == "" && tokens.AccessToken == "") {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "OIDC_MISSING_TOKEN"})
		return
	}

	claims := decodeJWTPayload(tokens.IDToken)
	role := resolveRoleFromClaims(claims)
	nowMs := time.Now().UnixMilli()

	userID := stringClaim(claims, "sub")
	if userID == "" {
		b := make([]byte, 4)
		_, _ = rand.Read(b)
		userID = "usr_" + hex.EncodeToString(b)
	}
	name := stringClaim(claims, "name")
	if name == "" {
		name = stringClaim(claims, "preferred_username")
	}
	if name == "" {
		name = "Opérateur SOC"
	}
	email := stringClaim(claims, "email")
	if email == "" {
		email = "operator@aegis.local"
	}

	session := UserSession{
		ID:        userID,
		Name:      name,
		Email:     email,
		Role:      role,
		TenantID:  h.cfg.TenantID,
		Exp:       nowMs + 86400_000,
		CreatedAt: nowMs,
		CtxHash:   ctxHash,
	}
	sealed, _ := SealSession(session, h.cfg.SessionSecret)
	w.Header().Set("Set-Cookie", SerializeSessionCookie(sealed, isHTTPS, 86400))
	http.Redirect(w, r, "/app/", http.StatusFound)
}

func (h *AuthHandler) handleMe(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate, private")
	session := ExtractSessionFromRequest(r, h.cfg.SessionSecret, h.requestContext(r))
	if session == nil {
		writeJSON(w, http.StatusUnauthorized, map[string]any{
			"authenticated": false,
			"message":       "Session non authentifiée, expirée ou empreinte Context-Binding invalide",
		})
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"authenticated": true,
		"user": map[string]any{
			"id":         session.ID,
			"name":       session.Name,
			"email":      session.Email,
			"role":       session.Role,
			"tenant_id":  session.TenantID,
			"expires_at": time.UnixMilli(session.Exp).UTC().Format(time.RFC3339),
		},
	})
}

func (h *AuthHandler) handleLogout(w http.ResponseWriter, r *http.Request, isHTTPS bool) {
	w.Header().Set("Set-Cookie", SerializeLogoutCookie(isHTTPS))
	logoutURL := "/api/auth/login"
	if h.isOIDCActive() {
		postLogout := h.publicOrigin(r, isHTTPS) + "/api/auth/login"
		if u, err := url.Parse(h.endSessionEndpoint()); err == nil {
			q := u.Query()
			q.Set("post_logout_redirect_uri", postLogout)
			q.Set("client_id", h.cfg.OIDC.ClientID)
			u.RawQuery = q.Encode()
			logoutURL = u.String()
		}
	}
	if r.Method == http.MethodGet {
		http.Redirect(w, r, logoutURL, http.StatusFound)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":     "success",
		"message":    "Session révoquée avec succès",
		"logout_url": logoutURL,
	})
}

func (h *AuthHandler) handleRefresh(w http.ResponseWriter, r *http.Request, isHTTPS bool) {
	session := ExtractSessionFromRequest(r, h.cfg.SessionSecret, h.requestContext(r))
	if session == nil {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"status": "error", "message": "Session invalide"})
		return
	}
	session.Exp = time.Now().UnixMilli() + 86400_000
	sealed, _ := SealSession(*session, h.cfg.SessionSecret)
	w.Header().Set("Set-Cookie", SerializeSessionCookie(sealed, isHTTPS, 86400))
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "success",
		"user": map[string]any{
			"id":         session.ID,
			"role":       session.Role,
			"tenant_id":  session.TenantID,
			"expires_at": time.UnixMilli(session.Exp).UTC().Format(time.RFC3339),
		},
	})
}

// EnrichBackendHeaders injecte les revendications d'identité extraites du cookie chiffré vers le Backend Go.
func (h *AuthHandler) EnrichBackendHeaders(r *http.Request, target http.Header) {
	session := ExtractSessionFromRequest(r, h.cfg.SessionSecret, h.requestContext(r))
	if session == nil {
		return
	}
	target.Set("X-Aegis-Tenant-Id", session.TenantID)
	target.Set("X-Aegis-User-Id", session.ID)
	target.Set("X-Aegis-User-Role", session.Role)
	target.Set("X-Aegis-User-Email", session.Email)
	if h.cfg.InternalAdminToken != "" {
		target.Set("X-Aegis-Internal-Token", h.cfg.InternalAdminToken)
	}
	target.Set("Authorization", fmt.Sprintf("Bearer aegis_token_%s_%s", session.TenantID, session.ID))
}

func decodeJWTPayload(token string) map[string]any {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return map[string]any{}
	}
	decoded, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return map[string]any{}
	}
	var claims map[string]any
	if err := json.Unmarshal(decoded, &claims); err != nil {
		return map[string]any{}
	}
	return claims
}

func stringClaim(claims map[string]any, key string) string {
	if v, ok := claims[key]; ok {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}

func resolveRoleFromClaims(claims map[string]any) string {
	var roles []string
	if arr, ok := claims["roles"].([]any); ok {
		for _, v := range arr {
			roles = append(roles, fmt.Sprint(v))
		}
	}
	if ra, ok := claims["realm_access"].(map[string]any); ok {
		if arr, ok := ra["roles"].([]any); ok {
			for _, v := range arr {
				roles = append(roles, fmt.Sprint(v))
			}
		}
	}
	for _, r := range roles {
		if r == "admin" {
			return "admin"
		}
	}
	for _, r := range roles {
		if r == "secops" {
			return "secops"
		}
	}
	return "viewer"
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
