package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseServerIDs(t *testing.T) {
	ids := parseServerIDs(" ABC123 , def456,,  ")
	if len(ids) != 2 || !ids["abc123"] || !ids["def456"] {
		t.Fatalf("unexpected ids: %v", ids)
	}
	if len(parseServerIDs("")) != 0 {
		t.Fatal("empty value should yield no ids")
	}
}

func TestMatchesAllowedServer(t *testing.T) {
	allowed := parseServerIDs("server-a,server-b")
	cases := []struct {
		name      string
		resources []plexResource
		want      bool
	}{
		{"no resources", nil, false},
		{"owned match", []plexResource{{ClientIdentifier: "server-a", Provides: "server"}}, true},
		{"shared match, mixed case", []plexResource{{ClientIdentifier: "SERVER-B", Provides: "server"}}, true},
		{"multi-role provides", []plexResource{{ClientIdentifier: "server-b", Provides: "client,server,player"}}, true},
		{"other server only", []plexResource{{ClientIdentifier: "stranger", Provides: "server"}}, false},
		{"matching id but not a server", []plexResource{{ClientIdentifier: "server-a", Provides: "client,player"}}, false},
		{"substring of provides is not enough", []plexResource{{ClientIdentifier: "server-a", Provides: "serverless"}}, false},
		{"one of many", []plexResource{
			{ClientIdentifier: "phone", Provides: "client,player"},
			{ClientIdentifier: "stranger", Provides: "server"},
			{ClientIdentifier: "server-a", Provides: "server"},
		}, true},
	}
	for _, c := range cases {
		if got := matchesAllowedServer(c.resources, allowed); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

func TestLoadServerIDs(t *testing.T) {
	if ids, msg := loadServerIDs("abc,def"); len(ids) != 2 || !strings.Contains(msg, "2 configured") {
		t.Fatalf("valid: got %v, %q", ids, msg)
	}
	// Blank (empty or whitespace) is treated as not set.
	for _, v := range []string{"", " ", "\t"} {
		if ids, msg := loadServerIDs(v); len(ids) != 0 || !strings.Contains(msg, "not set") {
			t.Errorf("%q: got %v, %q", v, ids, msg)
		}
	}
	// Set but unusable: check stays off (no startup failure), with its own warning.
	for _, v := range []string{",", " , ,"} {
		if ids, msg := loadServerIDs(v); len(ids) != 0 || !strings.Contains(msg, "contains no server IDs") {
			t.Errorf("%q: got %v, %q", v, ids, msg)
		}
	}
}

// fakePlex stands in for plex.tv: an approved PIN, a user, and the given
// /resources response.
func fakePlex(t *testing.T, resourcesStatus int, resources []map[string]string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasPrefix(r.URL.Path, "/pins/"):
			json.NewEncoder(w).Encode(map[string]interface{}{"id": 42, "authToken": "user-token"})
		case r.URL.Path == "/user":
			json.NewEncoder(w).Encode(map[string]interface{}{"id": 7, "email": "u@example.com", "username": "someone", "uuid": "uuid-7"})
		case r.URL.Path == "/resources":
			if r.Header.Get("X-Plex-Token") != "user-token" {
				t.Errorf("/resources called without the user's token")
			}
			w.WriteHeader(resourcesStatus)
			json.NewEncoder(w).Encode(resources)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

// runCallback sets up one pending OIDC session, calls /callback and returns
// the response plus whether an auth code was issued.
func runCallback(t *testing.T, plex *httptest.Server, allowed string) (*httptest.ResponseRecorder, bool) {
	t.Helper()
	oldBase, oldAllowed, oldConfig := plexAPIBaseURL, allowedServerIDs, globalConfig
	t.Cleanup(func() { plexAPIBaseURL, allowedServerIDs, globalConfig = oldBase, oldAllowed, oldConfig })

	plexAPIBaseURL = plex.URL
	allowedServerIDs = parseServerIDs(allowed)
	globalConfig = Config{ClientID: "client", RedirectURIs: []string{"https://app.example.com/cb"}}

	sessionMutex.Lock()
	oidcSessions = map[string]*OIDCSession{"sid": {
		PinID: 42, State: "st", Nonce: "n", RedirectURI: "https://app.example.com/cb",
		ExpiresAt: time.Now().Add(time.Minute),
	}}
	authCodes = map[string]*AuthCodeVal{}
	rateLimiters = map[string]*rateLimiter{}
	sessionMutex.Unlock()

	req := httptest.NewRequest("GET", "/callback", nil)
	req.AddCookie(&http.Cookie{Name: "plex_sid", Value: "sid"})
	rec := httptest.NewRecorder()
	handleCallback(rec, req)

	sessionMutex.RLock()
	issued := len(authCodes) > 0
	sessionMutex.RUnlock()
	return rec, issued
}

func TestCallbackServerAccess(t *testing.T) {
	member := []map[string]string{
		{"clientIdentifier": "phone", "provides": "client,player"},
		{"clientIdentifier": "my-server", "provides": "server"},
	}
	stranger := []map[string]string{
		{"clientIdentifier": "someone-elses-server", "provides": "server"},
	}
	cases := []struct {
		name       string
		allowed    string
		status     int
		resources  []map[string]string
		wantStatus int
		wantIssued bool
	}{
		{"member is let in", "my-server", 200, member, http.StatusFound, true},
		{"member of one of several servers", "other,MY-SERVER", 200, member, http.StatusFound, true},
		{"non-member is denied", "my-server", 200, stranger, http.StatusForbidden, false},
		{"user with no servers is denied", "my-server", 200, nil, http.StatusForbidden, false},
		{"plex.tv error fails closed", "my-server", 500, member, http.StatusBadGateway, false},
		{"check off when unset", "", 200, stranger, http.StatusFound, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rec, issued := runCallback(t, fakePlex(t, c.status, c.resources), c.allowed)
			if rec.Code != c.wantStatus {
				t.Fatalf("status %d, want %d (body: %s)", rec.Code, c.wantStatus, rec.Body.String())
			}
			if issued != c.wantIssued {
				t.Fatalf("auth code issued = %v, want %v", issued, c.wantIssued)
			}
			if c.wantIssued && !strings.HasPrefix(rec.Header().Get("Location"), "https://app.example.com/cb?") {
				t.Fatalf("unexpected redirect %q", rec.Header().Get("Location"))
			}
		})
	}
}

func TestLoadPlexProduct(t *testing.T) {
	cases := []struct {
		raw, want string
		warn      bool
	}{
		{"", defaultPlexProduct, false},
		{"   ", defaultPlexProduct, false},
		{"  The Family's Plex  ", "The Family's Plex", false},
		{"Komga", "Komga", false},
		{"Café Plex 🎬", "Café Plex 🎬", false},
		{"Evil\r\nX-Injected: 1", defaultPlexProduct, true},
		{"tab\there", defaultPlexProduct, true},
		{strings.Repeat("a", maxPlexProductLen), strings.Repeat("a", maxPlexProductLen), false},
		{strings.Repeat("a", maxPlexProductLen+1), defaultPlexProduct, true},
	}
	for _, c := range cases {
		got, msg := loadPlexProduct(c.raw)
		if got != c.want {
			t.Errorf("%q: got %q, want %q", c.raw, got, c.want)
		}
		if c.warn != strings.HasPrefix(msg, "WARNING") {
			t.Errorf("%q: warning = %q, want warning %v", c.raw, msg, c.warn)
		}
	}
}

func TestInitPlexClientID(t *testing.T) {
	dir := t.TempDir()
	first, err := initPlexClientID(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !plexClientIDPattern.MatchString(first) || first == legacyPlexClientID {
		t.Fatalf("unexpected generated id %q", first)
	}
	// Reloading returns the saved ID rather than a new one.
	again, err := initPlexClientID(dir)
	if err != nil || again != first {
		t.Fatalf("reload: got %q, %v; want %q", again, err, first)
	}
	// Two installs get different IDs.
	other, _ := initPlexClientID(t.TempDir())
	if other == first {
		t.Fatal("two installs generated the same client ID")
	}
	// A corrupted file is replaced with a fresh valid ID.
	path := filepath.Join(dir, "plex_client_id")
	if err := os.WriteFile(path, []byte("garbage\n"), 0600); err != nil {
		t.Fatal(err)
	}
	fixed, err := initPlexClientID(dir)
	if err != nil || !plexClientIDPattern.MatchString(fixed) {
		t.Fatalf("corrupt file: got %q, %v", fixed, err)
	}
}

func TestSetPlexHeaders(t *testing.T) {
	oldProduct, oldID := plexProduct, plexClientID
	t.Cleanup(func() { plexProduct, plexClientID = oldProduct, oldID })
	plexProduct, plexClientID = "The Family's Plex", "plex-oidc-bridge-0123456789abcdef0123456789abcdef"

	req := httptest.NewRequest("GET", "/", nil)
	setPlexHeaders(req)
	for h, want := range map[string]string{
		"X-Plex-Product":           "The Family's Plex",
		"X-Plex-Device-Name":       "The Family's Plex",
		"X-Plex-Client-Identifier": "plex-oidc-bridge-0123456789abcdef0123456789abcdef",
		"X-Plex-Version":           productVersion,
	} {
		if got := req.Header.Get(h); got != want {
			t.Errorf("%s = %q, want %q", h, got, want)
		}
	}
}

// TestAuthorizeShowsConfiguredName checks that the name and client ID reach
// both places Plex reads them: the PIN request headers and the sign-in link.
func TestAuthorizeShowsConfiguredName(t *testing.T) {
	const id = "plex-oidc-bridge-0123456789abcdef0123456789abcdef"
	var gotProduct, gotClient string
	plex := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" && r.URL.Path == "/pins" {
			gotProduct = r.Header.Get("X-Plex-Product")
			gotClient = r.Header.Get("X-Plex-Client-Identifier")
			w.WriteHeader(http.StatusCreated)
			json.NewEncoder(w).Encode(map[string]interface{}{"id": 42, "code": "abcd"})
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(plex.Close)

	oldBase, oldConfig, oldProduct, oldID, oldURL := plexAPIBaseURL, globalConfig, plexProduct, plexClientID, globalBaseURL
	t.Cleanup(func() {
		plexAPIBaseURL, globalConfig, plexProduct, plexClientID, globalBaseURL = oldBase, oldConfig, oldProduct, oldID, oldURL
	})
	plexAPIBaseURL = plex.URL
	globalConfig = Config{ClientID: "client", RedirectURIs: []string{"https://app.example.com/cb"}}
	globalBaseURL = "https://auth.example.com"
	plexProduct, plexClientID = "The Family's Plex", id
	sessionMutex.Lock()
	oidcSessions = map[string]*OIDCSession{}
	rateLimiters = map[string]*rateLimiter{}
	sessionMutex.Unlock()

	req := httptest.NewRequest("GET", "/authorize?client_id=client&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcb&state=s", nil)
	rec := httptest.NewRecorder()
	handleAuthorize(rec, req)

	if rec.Code != http.StatusFound {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	if gotProduct != "The Family's Plex" || gotClient != id {
		t.Fatalf("PIN request headers: product %q, client %q", gotProduct, gotClient)
	}
	loc := rec.Header().Get("Location")
	if !strings.Contains(loc, "clientID="+id) || !strings.Contains(loc, "context[device][product]=The%20Family%27s%20Plex") {
		t.Fatalf("sign-in link missing name or client ID: %s", loc)
	}
}
