package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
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
