package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"crypto/x509"
	"encoding/pem"

	"github.com/golang-jwt/jwt/v5"
)

// plexAPIBaseURL is the plex.tv API root. A var only so tests can point it at
// a fake server; it is never read from configuration.
var plexAPIBaseURL = "https://plex.tv/api/v2"

// plexCallbackBudget bounds all plex.tv calls made while handling /callback,
// kept below the server's 15s WriteTimeout so a slow plex.tv cannot cut the
// response off mid-write.
const plexCallbackBudget = 12 * time.Second

const (
	defaultPlexProduct = "PlexOIDCBridge"
	maxPlexProductLen  = 64
	productVersion     = "0.0.1"
	// legacyPlexClientID is the identifier every install sent before each one
	// got its own; it is only used if the per-install ID cannot be loaded.
	legacyPlexClientID = "plex-oidc-bridge-docker"
	maxStateSize       = 4096
	maxNonceSize       = 4096
	maxSessions        = 1000
	maxAuthCodes       = 1000
	rateLimitBurst     = 10
)

type Config struct {
	ClientID     string   `json:"client_id"`
	ClientSecret string   `json:"client_secret"`
	RedirectURIs []string `json:"redirect_uris"`
}

var (
	rsaPrivateKey     *rsa.PrivateKey
	rsaPublicKey      *rsa.PublicKey
	oidcSessions      = make(map[string]*OIDCSession) // Map random session id -> OIDC Session
	authCodes         = make(map[string]*AuthCodeVal) // Map auth_code -> User Info
	sessionMutex      sync.RWMutex
	globalBaseURL     string
	globalConfig      Config
	sessionTTL        time.Duration
	authCodeTTL       time.Duration
	rateLimitWindow   = time.Minute
	rateLimiters      = make(map[string]*rateLimiter)
	trustProxyHeaders bool
	clientIPHeader    string
	// allowedServerIDs holds the Plex server machine identifiers a user must
	// have access to (owned or shared). Empty means any Plex account may log in.
	allowedServerIDs map[string]bool
	// plexProduct is the app name Plex shows on its sign-in screen
	// ("<plexProduct> would like to sign in to your Plex account").
	plexProduct = defaultPlexProduct
	// plexClientID identifies this install to plex.tv (X-Plex-Client-Identifier).
	plexClientID = legacyPlexClientID
)

type OIDCSession struct {
	PinID        int
	State        string
	Nonce        string
	RedirectURI  string
	OriginalHost string
	ExpiresAt    time.Time
}

type AuthCodeVal struct {
	Email       string
	Username    string
	Nonce       string
	Subject     string
	ClientID    string
	RedirectURI string
	ExpiresAt   time.Time
}

type rateLimiter struct {
	count       int
	windowStart time.Time
}

type PinResponse struct {
	ID        int    `json:"id"`
	Code      string `json:"code"`
	AuthToken string `json:"authToken"`
}

type UserResponse struct {
	ID       int    `json:"id"`
	Email    string `json:"email"`
	Username string `json:"username"`
	Thumb    string `json:"thumb"`
	UUID     string `json:"uuid"`
}

type JWKS struct {
	Keys []JWK `json:"keys"`
}

type JWK struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	N   string `json:"n"`
	E   string `json:"e"`
	Alg string `json:"alg"`
}

func main() {
	// Setup config directory
	configDir := "config"
	if err := os.MkdirAll(configDir, 0700); err != nil {
		log.Fatalf("Failed to create config dir: %v", err)
	}

	// 1. Initialize RSA Keys
	if err := initKeys(configDir); err != nil {
		log.Fatalf("Failed to initialize RSA keys: %v", err)
	}

	// 1b. Plex app name and per-install Plex client ID
	var productMsg string
	plexProduct, productMsg = loadPlexProduct(os.Getenv("PLEX_PRODUCT"))
	if productMsg != "" {
		log.Println(productMsg)
	}
	if id, err := initPlexClientID(configDir); err != nil {
		log.Printf("WARNING: could not load or save the Plex client ID (%v); falling back to the shared legacy ID", err)
	} else {
		plexClientID = id
	}

	// 2. Initialize Client Config
	if err := initConfig(configDir); err != nil {
		log.Fatalf("Failed to initialize config: %v", err)
	}

	// 3. Configure TTLs
	sessionTTL = loadTTL("SESSION_TTL_MINUTES", 10)
	authCodeTTL = loadTTL("AUTH_CODE_TTL_MINUTES", 10)

	// 4. Trust proxy headers if explicitly enabled
	trustProxyHeaders = strings.EqualFold(normalizeInputString(os.Getenv("TRUST_PROXY_HEADERS")), "true")
	// CLIENT_IP_HEADER names the header the trusted proxy sets to the real
	// client IP. The operator must pick the one their proxy actually controls:
	// CF-Connecting-IP for Cloudflare, X-Real-IP or X-Forwarded-For for
	// nginx/Traefik/Pangolin, etc. Defaults to X-Forwarded-For (rightmost
	// entry). Only consulted when TRUST_PROXY_HEADERS=true.
	clientIPHeader = normalizeInputString(os.Getenv("CLIENT_IP_HEADER"))
	if clientIPHeader == "" {
		clientIPHeader = "X-Forwarded-For"
	}
	if trustProxyHeaders {
		log.Printf("TRUST_PROXY_HEADERS enabled: deriving client IP from the %q header", clientIPHeader)
	}

	// 5. Optional restriction to users with access to specific Plex servers
	// Never fatal: existing deployments without PLEX_SERVER_ID must keep
	// starting after an image update.
	var serverIDMsg string
	allowedServerIDs, serverIDMsg = loadServerIDs(os.Getenv("PLEX_SERVER_ID"))
	log.Println(serverIDMsg)

	// 6. Start cleanup ticker for expired sessions/codes
	go startCleanupTicker()

	http.HandleFunc("/.well-known/openid-configuration", handleDiscovery)
	http.HandleFunc("/.well-known/jwks.json", handleJWKS)
	http.HandleFunc("/authorize", handleAuthorize) // OIDC Start
	http.HandleFunc("/token", handleToken)         // OIDC Token Exchange
	http.HandleFunc("/userinfo", handleUserInfo)   // OIDC User Info
	http.HandleFunc("/callback", handleCallback)   // Plex Callback

	// Test Handlers - Only enabled if env var is set
	if strings.EqualFold(normalizeInputString(os.Getenv("ENABLE_TEST_ENDPOINTS")), "true") {
		log.Println("Enabling /test endpoints for debugging.")
		http.HandleFunc("/test", handleTestLogin)
		http.HandleFunc("/test/callback", handleTestCallback)
	}

	// Legacy root handler to fail gracefully or show info
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		fmt.Fprintf(w, "<h1>Plex OIDC Bridge</h1><p>This is an OIDC Provider. Point Cloudflare Access here.</p>")
	})

	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}

	// Calculate Global Base URL once
	globalBaseURL = os.Getenv("PUBLIC_URL")
	if globalBaseURL == "" {
		log.Fatalf("PUBLIC_URL is required. Set PUBLIC_URL to the externally reachable base URL (e.g., https://auth.example.com)")
	} else {
		globalBaseURL = strings.TrimSuffix(globalBaseURL, "/")
	}

	log.Printf("Server starting on port %s...", port)

	// Print Configuration for Cloudflare
	fmt.Println("==================================================================")
	fmt.Println("PLEX OIDC BRIDGE CONFIGURATION")
	fmt.Println("==================================================================")
	fmt.Printf("App ID (Client ID) : %s\n", globalConfig.ClientID)
	fmt.Printf("Client Secret      : %s\n", "(hidden)")
	fmt.Printf("Auth URL           : %s/authorize\n", globalBaseURL)
	fmt.Printf("Token URL          : %s/token\n", globalBaseURL)
	fmt.Printf("JWKS URL (Certs)   : %s/.well-known/jwks.json\n", globalBaseURL)
	fmt.Printf("Discovery URL      : %s/.well-known/openid-configuration\n", globalBaseURL)
	fmt.Printf("Plex app name      : %s\n", plexProduct)
	fmt.Println("==================================================================")

	srv := &http.Server{
		Addr:              ":" + port,
		Handler:           nil,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}

	if err := srv.ListenAndServe(); err != nil {
		log.Fatalf("Server failed: %v", err)
	}
}

// -----------------------------------------------------------------------------
// Initialization & Config
// -----------------------------------------------------------------------------

// fragmentEscape escapes a value for the app.plex.tv sign-in link. Spaces become
// %20 rather than "+", which a fragment parser may show literally.
func fragmentEscape(v string) string {
	return strings.ReplaceAll(url.QueryEscape(v), "+", "%20")
}

// setPlexHeaders adds the headers that identify this bridge to plex.tv.
func setPlexHeaders(req *http.Request) {
	req.Header.Set("X-Plex-Product", plexProduct)
	req.Header.Set("X-Plex-Device-Name", plexProduct)
	req.Header.Set("X-Plex-Version", productVersion)
	req.Header.Set("X-Plex-Client-Identifier", plexClientID)
}

// loadPlexProduct validates PLEX_PRODUCT, the app name shown on Plex's sign-in
// screen. Unset keeps the default. An unusable value (control characters such
// as line breaks, or longer than maxPlexProductLen) falls back to the default
// with a warning rather than stopping startup. The second return value is a
// log line, or "" when there is nothing to report.
func loadPlexProduct(raw string) (string, string) {
	name := strings.TrimSpace(raw)
	if name == "" {
		return defaultPlexProduct, ""
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return defaultPlexProduct, fmt.Sprintf("WARNING: PLEX_PRODUCT contains control characters; using %q instead", defaultPlexProduct)
		}
	}
	if n := len([]rune(name)); n > maxPlexProductLen {
		return defaultPlexProduct, fmt.Sprintf("WARNING: PLEX_PRODUCT is %d characters (max %d); using %q instead", n, maxPlexProductLen, defaultPlexProduct)
	}
	return name, fmt.Sprintf("Plex sign-in screen will show the app name %q", name)
}

// plexClientIDPattern matches IDs this bridge generates.
var plexClientIDPattern = regexp.MustCompile(`^plex-oidc-bridge-[0-9a-f]{32}$`)

// initPlexClientID loads this install's Plex client identifier from
// dir/plex_client_id, generating and saving a random one on first start.
// Plex lists each client identifier as a separate device in a user's account,
// so installs must not share one.
func initPlexClientID(dir string) (string, error) {
	path := filepath.Join(dir, "plex_client_id")
	if b, err := os.ReadFile(path); err == nil {
		id := strings.TrimSpace(string(b))
		if plexClientIDPattern.MatchString(id) {
			return id, nil
		}
		log.Printf("WARNING: %s does not contain a valid client ID; generating a new one", path)
	} else if !os.IsNotExist(err) {
		return "", err
	}

	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	id := "plex-oidc-bridge-" + hex.EncodeToString(buf)
	if err := os.WriteFile(path, []byte(id+"\n"), 0600); err != nil {
		return "", err
	}
	log.Printf("Generated a new Plex client ID and saved it to %s", path)
	return id, nil
}

func initKeys(dir string) error {
	keyPath := fmt.Sprintf("%s/oidc.key", dir)

	// Try to load existing key
	if _, err := os.Stat(keyPath); err == nil {
		log.Printf("Loading RSA key from %s", keyPath)
		keyBytes, err := os.ReadFile(keyPath)
		if err != nil {
			return err
		}
		block, _ := pem.Decode(keyBytes)
		if block == nil {
			return fmt.Errorf("failed to parse PEM block containing the key")
		}
		rsaPrivateKey, err = x509.ParsePKCS1PrivateKey(block.Bytes)
		if err != nil {
			return err
		}
		rsaPublicKey = &rsaPrivateKey.PublicKey
		if err := os.Chmod(keyPath, 0600); err != nil {
			log.Printf("WARNING: failed to set permissions on %s: %v", keyPath, err)
		}
		return nil
	}

	// Generate new key
	log.Printf("Generating new RSA keypair and saving to %s", keyPath)
	var err error
	rsaPrivateKey, err = rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		return err
	}
	rsaPublicKey = &rsaPrivateKey.PublicKey

	// Save
	keyBytes := x509.MarshalPKCS1PrivateKey(rsaPrivateKey)
	pemBlock := &pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: keyBytes,
	}
	f, err := os.Create(keyPath)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := pem.Encode(f, pemBlock); err != nil {
		return err
	}
	if err := os.Chmod(keyPath, 0600); err != nil {
		log.Printf("WARNING: failed to set permissions on %s: %v", keyPath, err)
	}
	return nil
}

func initConfig(dir string) error {
	path := fmt.Sprintf("%s/clients.json", dir)

	// Load from Env if present
	envID := normalizeInputString(os.Getenv("OIDC_CLIENT_ID"))
	envSecret := normalizeInputString(os.Getenv("OIDC_CLIENT_SECRET"))
	envRedirects := parseRedirects(os.Getenv("ALLOWED_REDIRECT_URIS"))

	// Try to load file
	if _, err := os.Stat(path); err == nil {
		log.Printf("Loading client config from %s", path)
		fileBytes, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if err := json.Unmarshal(fileBytes, &globalConfig); err != nil {
			return fmt.Errorf("invalid clients config: %w", err)
		}
	}

	// If env vars are set, they override file (or file didn't exist)
	if envID != "" {
		globalConfig.ClientID = envID
	}
	if envSecret != "" {
		globalConfig.ClientSecret = envSecret
	}
	if len(envRedirects) > 0 {
		globalConfig.RedirectURIs = envRedirects
	}

	globalConfig.RedirectURIs = cleanRedirectList(globalConfig.RedirectURIs)

	// If nothing is set anywhere, generate defaults
	if globalConfig.ClientID == "" {
		globalConfig.ClientID = generateRandomString(24)
	}
	if globalConfig.ClientSecret == "" {
		globalConfig.ClientSecret = generateRandomString(32)
	}

	// Save back to file to ensure persistence
	fileBytes, err := json.MarshalIndent(globalConfig, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, fileBytes, 0600)
}

func parseRedirects(val string) []string {
	if val == "" {
		return nil
	}
	parts := strings.Split(val, ",")
	res := make([]string, 0, len(parts))
	for _, p := range parts {
		if canon, ok := canonicalizeRedirect(p); ok {
			res = append(res, canon)
		}
	}
	return res
}

func cleanRedirectList(list []string) []string {
	res := make([]string, 0, len(list))
	for _, p := range list {
		if canon, ok := canonicalizeRedirect(p); ok {
			res = append(res, canon)
		}
	}
	return res
}

func normalizeRedirect(uri string) string {
	return strings.Trim(uri, " \t\r\n\"'`“”‘’")
}

func normalizeInputString(val string) string {
	return strings.Trim(val, " \t\r\n\"'`“”‘’")
}

func canonicalizeRedirect(uri string) (string, bool) {
	clean := normalizeRedirect(uri)
	if clean == "" {
		return "", false
	}
	u, err := url.Parse(clean)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Fragment != "" || u.User != nil {
		return "", false
	}
	return u.String(), true
}

func loadTTL(envName string, defaultMinutes int) time.Duration {
	val := os.Getenv(envName)
	if val == "" {
		return time.Duration(defaultMinutes) * time.Minute
	}
	mins, err := strconv.Atoi(val)
	if err != nil || mins <= 0 {
		log.Printf("Invalid %s=%s, defaulting to %d minutes", envName, val, defaultMinutes)
		return time.Duration(defaultMinutes) * time.Minute
	}
	return time.Duration(mins) * time.Minute
}

func startCleanupTicker() {
	ticker := time.NewTicker(time.Minute)
	for range ticker.C {
		cleanupExpired()
	}
}

func cleanupExpired() {
	now := time.Now()
	sessionMutex.Lock()
	for pinID, sess := range oidcSessions {
		if now.After(sess.ExpiresAt) {
			delete(oidcSessions, pinID)
		}
	}
	for code, val := range authCodes {
		if now.After(val.ExpiresAt) {
			delete(authCodes, code)
		}
	}
	for key, rl := range rateLimiters {
		if now.Sub(rl.windowStart) > 2*rateLimitWindow {
			delete(rateLimiters, key)
		}
	}
	sessionMutex.Unlock()
}

func allowRequest(endpoint string, r *http.Request) bool {
	ip := clientIP(r)
	if ip == "" {
		ip = "unknown"
	}
	key := endpoint + "|" + ip
	now := time.Now()

	sessionMutex.Lock()
	rl, ok := rateLimiters[key]
	if !ok || now.Sub(rl.windowStart) >= rateLimitWindow {
		rl = &rateLimiter{count: 0, windowStart: now}
		rateLimiters[key] = rl
	}
	if rl.count >= rateLimitBurst {
		sessionMutex.Unlock()
		return false
	}
	rl.count++
	sessionMutex.Unlock()
	return true
}

func clientIP(r *http.Request) string {
	if trustProxyHeaders {
		if ip := proxyClientIP(r); ip != "" {
			return ip
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil && net.ParseIP(host) != nil {
		return host
	}
	return r.RemoteAddr
}

// proxyClientIP reads the configured CLIENT_IP_HEADER. For a comma-separated
// chain (X-Forwarded-For) it trusts the RIGHTMOST entry: the trusted proxy
// appends the address it saw, so the last value is the nearest hop it vouches
// for. A client can only prepend values on the left, so reading anything but
// the rightmost would let an attacker spoof their IP and bypass the per-IP
// rate limiter. Single-value headers (CF-Connecting-IP, X-Real-IP, ...) are
// set by the proxy and used as-is. Returns "" if the header is absent or not
// a valid IP, so the caller falls back to the direct connection address.
func proxyClientIP(r *http.Request) string {
	raw := r.Header.Get(clientIPHeader)
	if raw == "" {
		return ""
	}
	candidate := raw
	if i := strings.LastIndex(raw, ","); i >= 0 {
		candidate = raw[i+1:]
	}
	candidate = strings.TrimSpace(candidate)
	if net.ParseIP(candidate) != nil {
		return candidate
	}
	return ""
}

func sanitizeForLog(s string, max int) string {
	if len(s) > max {
		return s[:max] + "..."
	}
	return s
}

func secretsEqual(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func validateAudience(aud interface{}, expected string) bool {
	switch v := aud.(type) {
	case string:
		return v == expected
	case []interface{}:
		for _, item := range v {
			if s, ok := item.(string); ok && s == expected {
				return true
			}
		}
	}
	return false
}

func isRedirectAllowed(uri string) bool {
	if len(globalConfig.RedirectURIs) == 0 {
		return false
	}
	canon, ok := canonicalizeRedirect(uri)
	if !ok {
		return false
	}
	for _, allowed := range globalConfig.RedirectURIs {
		if canon == allowed {
			return true
		}
	}
	return false
}

// -----------------------------------------------------------------------------
// OIDC Endpoints
// -----------------------------------------------------------------------------
func handleDiscovery(w http.ResponseWriter, r *http.Request) {
	baseURL := getBaseURL(r)
	resp := map[string]interface{}{
		"issuer":                 baseURL,
		"authorization_endpoint": baseURL + "/authorize",
		"token_endpoint":         baseURL + "/token",
		"userinfo_endpoint":      baseURL + "/userinfo",
		"jwks_uri":               baseURL + "/.well-known/jwks.json",
		"response_types_supported": []string{
			"code",
		},
		"subject_types_supported": []string{
			"public",
		},
		"id_token_signing_alg_values_supported": []string{
			"RS256",
		},
		"scopes_supported": []string{
			"openid", "email", "profile",
		},
		"claims_supported": []string{
			"iss", "sub", "aud", "exp", "iat", "email", "preferred_username",
		},
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(resp)
}

func handleJWKS(w http.ResponseWriter, r *http.Request) {
	jwk := JWK{
		Kty: "RSA",
		Kid: "1", // Simplified Key ID
		Use: "sig",
		Alg: "RS256",
		N:   base64.RawURLEncoding.EncodeToString(rsaPublicKey.N.Bytes()),
		E:   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(rsaPublicKey.E)).Bytes()),
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(JWKS{Keys: []JWK{jwk}})
}

func handleAuthorize(w http.ResponseWriter, r *http.Request) {
	if !allowRequest("/authorize", r) {
		http.Error(w, "Too many requests", http.StatusTooManyRequests)
		return
	}
	// 1. Parse OIDC parameters
	oidcClientID := normalizeInputString(r.URL.Query().Get("client_id"))
	redirectURI := r.URL.Query().Get("redirect_uri")
	state := r.URL.Query().Get("state")
	nonce := r.URL.Query().Get("nonce")

	if len(state) > maxStateSize || len(nonce) > maxNonceSize {
		http.Error(w, "State or nonce too large", http.StatusBadRequest)
		return
	}

	canonRedirect, ok := canonicalizeRedirect(redirectURI)
	log.Printf("/authorize request client_id=%s redirect_uri_clean=%s state_len=%d", oidcClientID, sanitizeForLog(canonRedirect, 256), len(state))
	if !ok {
		http.Error(w, "Invalid redirect_uri", http.StatusBadRequest)
		return
	}

	if oidcClientID != globalConfig.ClientID {
		log.Printf("/authorize reject client_id mismatch: got=%s expected=%s", sanitizeForLog(oidcClientID, 64), sanitizeForLog(globalConfig.ClientID, 64))
		http.Error(w, "Invalid client_id", http.StatusUnauthorized)
		return
	}

	if !isRedirectAllowed(canonRedirect) {
		log.Printf("/authorize reject redirect_uri not allowed: got=%s expected_any_of=%v", sanitizeForLog(canonRedirect, 256), globalConfig.RedirectURIs)
		http.Error(w, "Unregistered redirect_uri", http.StatusUnauthorized)
		return
	}

	// 2. Start Plex Auth Flow
	pin, err := createPlexPIN()
	if err != nil {
		http.Error(w, "Failed to contact Plex", http.StatusBadGateway)
		return
	}

	// 3. Store OIDC State mapped to random session ID (opaque to client)
	sid := generateRandomString(48)
	sessionMutex.Lock()
	if len(oidcSessions) >= maxSessions {
		sessionMutex.Unlock()
		http.Error(w, "Too many active sessions", http.StatusTooManyRequests)
		return
	}
	oidcSessions[sid] = &OIDCSession{
		PinID:        pin.ID,
		State:        state,
		Nonce:        nonce,
		RedirectURI:  canonRedirect,
		OriginalHost: r.Host,
		ExpiresAt:    time.Now().Add(sessionTTL),
	}
	sessionMutex.Unlock()

	// 4. Build Plex Redirect URL and set Cookie
	baseURL := getBaseURL(r)
	callbackURL := fmt.Sprintf("%s/callback", baseURL)
	http.SetCookie(w, &http.Cookie{
		Name:     "plex_sid",
		Value:    sid,
		Path:     "/",
		HttpOnly: true,
		Secure:   true, // PUBLIC_URL must be HTTPS in deployment; browsers also allow Secure cookies on http://localhost
		SameSite: http.SameSiteLaxMode,
	})

	forwardURL := url.QueryEscape(callbackURL)
	plexAuthURL := fmt.Sprintf("https://app.plex.tv/auth#?clientID=%s&code=%s&forwardUrl=%s&context[device][product]=%s",
		url.QueryEscape(plexClientID), url.QueryEscape(pin.Code), forwardURL, fragmentEscape(plexProduct))

	http.Redirect(w, r, plexAuthURL, http.StatusFound)
}

func handleToken(w http.ResponseWriter, r *http.Request) {
	if !allowRequest("/token", r) {
		http.Error(w, "Too many requests", http.StatusTooManyRequests)
		return
	}
	if r.Method != "POST" {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// Protect against oversized POST bodies
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)

	if err := r.ParseForm(); err != nil {
		http.Error(w, "Failed to parse form", http.StatusBadRequest)
		return
	}

	grantType := r.FormValue("grant_type")
	if grantType != "authorization_code" {
		http.Error(w, "Unsupported grant_type", http.StatusBadRequest)
		return
	}

	code := r.FormValue("code")
	redirectURI := r.FormValue("redirect_uri")
	canonRedirect, ok := canonicalizeRedirect(redirectURI)
	if !ok {
		http.Error(w, "Invalid redirect_uri", http.StatusBadRequest)
		return
	}

	log.Printf("/token request grant_type=%s client_id=%s redirect_uri=%s", grantType, sanitizeForLog(r.FormValue("client_id"), 64), sanitizeForLog(canonRedirect, 256))

	// Validate Client
	// 1. Check Basic Auth
	clientID, clientSecret, ok := r.BasicAuth()

	// 2. Fallback to POST parameters if Basic Auth missing
	if !ok {
		clientID = r.FormValue("client_id")
		clientSecret = r.FormValue("client_secret")
	}
	clientID = normalizeInputString(clientID)
	clientSecret = normalizeInputString(clientSecret)

	if clientID != globalConfig.ClientID || !secretsEqual(clientSecret, globalConfig.ClientSecret) {
		log.Printf("/token reject client creds mismatch: got_id=%s expected_id=%s got_secret_set=%t", sanitizeForLog(clientID, 64), sanitizeForLog(globalConfig.ClientID, 64), clientSecret != "")
		http.Error(w, "Invalid client credentials", http.StatusUnauthorized)
		return
	}

	sessionMutex.Lock()
	val, ok := authCodes[code]
	if !ok {
		sessionMutex.Unlock()
		http.Error(w, "Invalid code", http.StatusBadRequest)
		return
	}

	now := time.Now()
	if now.After(val.ExpiresAt) {
		delete(authCodes, code)
		sessionMutex.Unlock()
		http.Error(w, "Expired code", http.StatusBadRequest)
		return
	}

	if val.ClientID != clientID || val.RedirectURI != canonRedirect {
		sessionMutex.Unlock()
		http.Error(w, "Invalid code binding", http.StatusUnauthorized)
		return
	}

	delete(authCodes, code)
	sessionMutex.Unlock()

	// Generate JWT
	baseURL := getBaseURL(r)
	subject := val.Subject
	if subject == "" {
		subject = val.Email
	}

	claims := jwt.MapClaims{
		"iss":                baseURL,
		"sub":                subject,
		"aud":                val.ClientID,
		"exp":                now.Add(time.Hour).Unix(),
		"iat":                now.Unix(),
		"email":              val.Email,
		"email_verified":     true,
		"preferred_username": val.Username,
		"name":               val.Username,
		"nonce":              val.Nonce,
	}

	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["kid"] = "1"

	tokenString, err := token.SignedString(rsaPrivateKey)
	if err != nil {
		http.Error(w, "Failed to sign token", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"access_token": tokenString, // We use the same for now, or could be opaque
		"id_token":     tokenString,
		"token_type":   "Bearer",
		"expires_in":   3600,
	})
}

func handleUserInfo(w http.ResponseWriter, r *http.Request) {
	// Rate limit: each request triggers an RSA signature verification, so cap
	// unauthenticated callers to avoid cheap CPU-exhaustion.
	if !allowRequest("/userinfo", r) {
		http.Error(w, "Too many requests", http.StatusTooManyRequests)
		return
	}
	// Parse Bearer token
	authHeader := r.Header.Get("Authorization")
	parts := strings.Split(authHeader, " ")
	if len(parts) != 2 || parts[0] != "Bearer" {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	parser := jwt.NewParser(jwt.WithValidMethods([]string{jwt.SigningMethodRS256.Alg()}))
	token, err := parser.Parse(parts[1], func(t *jwt.Token) (interface{}, error) {
		return rsaPublicKey, nil
	})

	if err != nil || token == nil || !token.Valid {
		http.Error(w, "Invalid token", http.StatusUnauthorized)
		return
	}

	claims, ok := token.Claims.(jwt.MapClaims)
	if !ok {
		http.Error(w, "Invalid claims", http.StatusUnauthorized)
		return
	}

	now := time.Now().Unix()
	exp, ok := claims["exp"].(float64)
	if !ok || int64(exp) < now {
		http.Error(w, "Token expired", http.StatusUnauthorized)
		return
	}

	iss, ok := claims["iss"].(string)
	if !ok || iss != globalBaseURL {
		http.Error(w, "Invalid issuer", http.StatusUnauthorized)
		return
	}

	aud := claims["aud"]
	if !validateAudience(aud, globalConfig.ClientID) {
		http.Error(w, "Invalid audience", http.StatusUnauthorized)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"sub":                claims["sub"],
		"email":              claims["email"],
		"preferred_username": claims["preferred_username"],
	})
}

// -----------------------------------------------------------------------------
// Plex Logic
// -----------------------------------------------------------------------------

func createPlexPIN() (*PinResponse, error) {
	client := &http.Client{Timeout: 10 * time.Second}
	req, err := http.NewRequest("POST", plexAPIBaseURL+"/pins?strong=true", nil)
	if err != nil {
		return nil, err
	}

	req.Header.Set("Accept", "application/json")
	setPlexHeaders(req)

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		io.Copy(io.Discard, resp.Body)
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}

	var pin PinResponse
	if err := json.NewDecoder(resp.Body).Decode(&pin); err != nil {
		return nil, err
	}
	return &pin, nil
}

func handleCallback(w http.ResponseWriter, r *http.Request) {
	if !allowRequest("/callback", r) {
		http.Error(w, "Too many requests", http.StatusTooManyRequests)
		return
	}
	// 1. Get session ID from cookie
	cookie, err := r.Cookie("plex_sid")
	if err != nil {
		http.Error(w, "Session expired or invalid", http.StatusBadRequest)
		return
	}
	sid := cookie.Value

	// 2. Retrieve OIDC Session
	sessionMutex.RLock()
	oidcSession, ok := oidcSessions[sid]
	sessionMutex.RUnlock()

	if !ok {
		http.Error(w, "OIDC Session not found", http.StatusBadRequest)
		return
	}

	if time.Now().After(oidcSession.ExpiresAt) {
		sessionMutex.Lock()
		delete(oidcSessions, sid)
		sessionMutex.Unlock()
		http.Error(w, "Session expired", http.StatusBadRequest)
		return
	}

	// All plex.tv calls below share one deadline (see plexCallbackBudget).
	ctx, cancel := context.WithTimeout(r.Context(), plexCallbackBudget)
	defer cancel()

	// 3. Check Plex PIN
	client := &http.Client{Timeout: 10 * time.Second}
	// Host is the constant plex.tv API; the PIN ID is the integer Plex returned in /authorize.
	req, err := http.NewRequestWithContext(ctx, "GET", plexAPIBaseURL+"/pins/"+strconv.Itoa(oidcSession.PinID), nil)
	if err != nil {
		http.Error(w, "Failed", http.StatusInternalServerError)
		return
	}
	req.Header.Set("Accept", "application/json")
	setPlexHeaders(req)

	resp, err := client.Do(req)
	if err != nil {
		http.Error(w, "Failed", http.StatusInternalServerError)
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		io.Copy(io.Discard, resp.Body)
		http.Error(w, "Failed to verify PIN", http.StatusUnauthorized)
		return
	}

	var pin PinResponse
	if err := json.NewDecoder(resp.Body).Decode(&pin); err != nil {
		http.Error(w, "Failed to parse Plex response", http.StatusBadGateway)
		return
	}

	if pin.AuthToken == "" {
		http.Error(w, "Details: Plex denied access", http.StatusUnauthorized)
		return
	}

	// 4. Get User Details
	user, err := getUserDetails(ctx, pin.AuthToken)
	if err != nil {
		http.Error(w, "Failed to get user", http.StatusInternalServerError)
		return
	}

	// 5. Optionally require access to one of the configured Plex servers
	if len(allowedServerIDs) > 0 {
		hasAccess, err := userHasServerAccess(ctx, pin.AuthToken)
		if err != nil {
			log.Printf("Server access check failed for user %s: %v", sanitizeForLog(user.Username, 64), err)
			http.Error(w, "Failed to verify Plex server access", http.StatusBadGateway)
			return
		}
		if !hasAccess {
			log.Printf("Login denied: user %s has no access to a configured Plex server", sanitizeForLog(user.Username, 64))
			sessionMutex.Lock()
			delete(oidcSessions, sid)
			sessionMutex.Unlock()
			http.Error(w, "User does not have access to this Plex server", http.StatusForbidden)
			return
		}
	}

	// 6. Generate Internal Auth Code
	authCode := generateRandomString(32)
	sessionMutex.Lock()
	if len(authCodes) >= maxAuthCodes {
		sessionMutex.Unlock()
		http.Error(w, "Too many active auth codes", http.StatusTooManyRequests)
		return
	}
	authCodes[authCode] = &AuthCodeVal{
		Email:       user.Email,
		Username:    user.Username,
		Nonce:       oidcSession.Nonce,
		Subject:     user.UUID,
		ClientID:    globalConfig.ClientID,
		RedirectURI: oidcSession.RedirectURI,
		ExpiresAt:   time.Now().Add(authCodeTTL),
	}
	// Clean up session
	delete(oidcSessions, sid)
	sessionMutex.Unlock()

	// 7. Redirect back to the relying party. RedirectURI was checked against the
	// ALLOWED_REDIRECT_URIS allowlist in /authorize; check again before redirecting.
	if !isRedirectAllowed(oidcSession.RedirectURI) {
		http.Error(w, "Unregistered redirect_uri", http.StatusBadRequest)
		return
	}
	cbURL, err := url.Parse(oidcSession.RedirectURI)
	if err != nil {
		http.Error(w, "Invalid redirect", http.StatusBadRequest)
		return
	}
	q := cbURL.Query()
	q.Set("code", authCode)
	q.Set("state", oidcSession.State)
	cbURL.RawQuery = q.Encode()

	http.SetCookie(w, &http.Cookie{
		Name:     "plex_sid",
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})

	// Target is an allowlisted redirect_uri (checked above).
	// nosemgrep: go.lang.security.injection.open-redirect.open-redirect
	http.Redirect(w, r, cbURL.String(), http.StatusFound)
}

func getUserDetails(ctx context.Context, token string) (*UserResponse, error) {
	client := &http.Client{Timeout: 10 * time.Second}
	req, err := http.NewRequestWithContext(ctx, "GET", plexAPIBaseURL+"/user", nil)
	if err != nil {
		return nil, err
	}

	req.Header.Set("Accept", "application/json")
	setPlexHeaders(req)
	req.Header.Set("X-Plex-Token", token)

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		io.Copy(io.Discard, resp.Body)
		return nil, fmt.Errorf("API returned %d", resp.StatusCode)
	}

	var userResp UserResponse
	if err := json.NewDecoder(resp.Body).Decode(&userResp); err != nil {
		return nil, err
	}

	return &userResp, nil
}

// parseServerIDs splits a comma-separated list of Plex server machine
// identifiers into a lookup set. Identifiers are compared case-insensitively.
func parseServerIDs(val string) map[string]bool {
	ids := make(map[string]bool)
	for _, part := range strings.Split(val, ",") {
		id := strings.ToLower(normalizeInputString(part))
		if id != "" {
			ids[id] = true
		}
	}
	return ids
}

// loadServerIDs parses PLEX_SERVER_ID and returns the startup log line that
// describes the result. A value that holds no IDs (unset, empty, " " or ",")
// leaves the check off. It does not stop startup, so deployments without the
// variable keep working, but a value that was set yet unusable gets its own
// warning so the operator does not assume logins are restricted.
func loadServerIDs(raw string) (map[string]bool, string) {
	ids := parseServerIDs(raw)
	switch {
	case len(ids) > 0:
		return ids, fmt.Sprintf("PLEX_SERVER_ID set: only users with access to %d configured Plex server(s) may log in", len(ids))
	case strings.TrimSpace(raw) != "":
		return ids, fmt.Sprintf("WARNING: PLEX_SERVER_ID is set to %q but contains no server IDs, so the check is OFF and ANY Plex account can log in. Set it to your server's machine identifier.", raw)
	default:
		return ids, "WARNING: PLEX_SERVER_ID is not set: ANY Plex account can log in. Set it to restrict logins to users of your server."
	}
}

// plexResource is the subset of a plex.tv /resources entry we need.
type plexResource struct {
	ClientIdentifier string `json:"clientIdentifier"`
	Provides         string `json:"provides"`
}

// maxResourcesBody caps the /resources response we will read.
const maxResourcesBody = 5 << 20

// userHasServerAccess reports whether the user behind token can reach any
// server listed in PLEX_SERVER_ID. plex.tv only returns servers the user owns
// or that have been shared with them, so a match means access was granted.
func userHasServerAccess(ctx context.Context, token string) (bool, error) {
	client := &http.Client{Timeout: 10 * time.Second}
	req, err := http.NewRequestWithContext(ctx, "GET", plexAPIBaseURL+"/resources", nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("Accept", "application/json")
	setPlexHeaders(req)
	req.Header.Set("X-Plex-Token", token)

	resp, err := client.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		io.Copy(io.Discard, resp.Body)
		return false, fmt.Errorf("resources API returned %d", resp.StatusCode)
	}

	var resources []plexResource
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResourcesBody)).Decode(&resources); err != nil {
		return false, err
	}
	return matchesAllowedServer(resources, allowedServerIDs), nil
}

// matchesAllowedServer reports whether any server resource is in allowed.
func matchesAllowedServer(resources []plexResource, allowed map[string]bool) bool {
	for _, res := range resources {
		if !providesServer(res.Provides) {
			continue
		}
		if allowed[strings.ToLower(strings.TrimSpace(res.ClientIdentifier))] {
			return true
		}
	}
	return false
}

func providesServer(provides string) bool {
	for _, p := range strings.Split(provides, ",") {
		if strings.TrimSpace(p) == "server" {
			return true
		}
	}
	return false
}

func getBaseURL(r *http.Request) string {
	if globalBaseURL != "" {
		return globalBaseURL
	}
	// Fallback to request host
	protocol := "http"
	if r.TLS != nil {
		protocol = "https"
	}
	return fmt.Sprintf("%s://%s", protocol, r.Host)
}

func generateRandomString(n int) string {
	const letters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	ret := make([]byte, n)
	for i := 0; i < n; i++ {
		num, _ := rand.Int(rand.Reader, big.NewInt(int64(len(letters))))
		ret[i] = letters[num.Int64()]
	}
	return string(ret)
}

// -----------------------------------------------------------------------------
// Test Mode Logic
// -----------------------------------------------------------------------------

func handleTestLogin(w http.ResponseWriter, r *http.Request) {
	baseURL := getBaseURL(r)
	testRedirect := baseURL + "/test/callback"
	if !isRedirectAllowed(testRedirect) {
		http.Error(w, "Test redirect not allowed; add it to ALLOWED_REDIRECT_URIS", http.StatusForbidden)
		return
	}
	// Construct valid OIDC request with configured client_id
	redirect := fmt.Sprintf("%s/authorize?client_id=%s&redirect_uri=%s&response_type=code&scope=openid%%20profile%%20email&state=teststate&nonce=testnonce", baseURL, globalConfig.ClientID, url.QueryEscape(testRedirect))
	http.Redirect(w, r, redirect, http.StatusFound)
}

func handleTestCallback(w http.ResponseWriter, r *http.Request) {
	code := r.URL.Query().Get("code")
	if code == "" {
		http.Error(w, "No code returned", http.StatusBadRequest)
		return
	}

	// Exchange for token
	baseURL := getBaseURL(r)

	vals := url.Values{}
	vals.Set("grant_type", "authorization_code")
	vals.Set("code", code)
	vals.Set("redirect_uri", baseURL+"/test/callback")
	vals.Set("client_id", globalConfig.ClientID)
	vals.Set("client_secret", globalConfig.ClientSecret)

	resp, err := http.PostForm(baseURL+"/token", vals)
	if err != nil {
		http.Error(w, fmt.Sprintf("Token exchange failed: %v", err), http.StatusInternalServerError)
		return
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)
	escapedBody := html.EscapeString(string(body))

	w.Header().Set("Content-Type", "text/html")
	fmt.Fprintf(w, "<h1>Test Complete</h1>")
	fmt.Fprintf(w, "<h2>Token Response</h2><pre>%s</pre>", escapedBody)

	// Parse ID Token to show claims
	var tokenResp map[string]interface{}
	if err := json.Unmarshal(body, &tokenResp); err != nil {
		http.Error(w, fmt.Sprintf("Failed to parse token response: %v", err), http.StatusBadGateway)
		return
	}

	if idToken, ok := tokenResp["id_token"].(string); ok {
		fmt.Fprintf(w, "<h2>ID Token Claims</h2>")
		// decode parts
		parts := strings.Split(idToken, ".")
		if len(parts) > 1 {
			payload, _ := base64.RawURLEncoding.DecodeString(parts[1])
			// Prettify json
			var prettyJSON bytes.Buffer
			json.Indent(&prettyJSON, payload, "", "  ")
			fmt.Fprintf(w, "<pre>%s</pre>", html.EscapeString(prettyJSON.String()))
		}
	}
}
