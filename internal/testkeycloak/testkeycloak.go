// Package testkeycloak provides test helpers shared by all gocloak version
// packages.
package testkeycloak

import (
	"encoding/json"
	"net/http"
	"os"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

// Integration test settings, matching docker-compose.yml and testdata.
const (
	Hostname     = "http://localhost:8080"
	Realm        = "gocloak"
	ClientID     = "gocloak"
	ClientSecret = "gocloak-secret"
)

// FakeRealm is the realm served by Fake.
const FakeRealm = "test"

const tokenLifetimeSeconds = 300

// Fake is a token endpoint that accepts only the given assertion and/or
// secret, recording every request's form values.
type Fake struct {
	AcceptAssertion string
	AcceptSecret    string

	mu       sync.Mutex
	requests []map[string]string
}

func (f *Fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/realms/"+FakeRealm+"/protocol/openid-connect/token" || r.ParseForm() != nil {
		http.NotFound(w, r)

		return
	}

	form := map[string]string{}
	for k := range r.PostForm {
		form[k] = r.PostForm.Get(k)
	}

	if _, secret, ok := r.BasicAuth(); ok { // gocloak sends the secret via basic auth
		form["client_secret"] = secret
	}

	f.mu.Lock()
	f.requests = append(f.requests, form)
	f.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")

	ok := (f.AcceptAssertion != "" && form["client_assertion"] == f.AcceptAssertion) ||
		(f.AcceptSecret != "" && form["client_secret"] == f.AcceptSecret)
	if !ok {
		w.WriteHeader(http.StatusUnauthorized)

		err := json.NewEncoder(w).Encode(map[string]string{"error": "invalid_client", "error_description": "Invalid client credentials"})
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}

		return
	}

	err := json.NewEncoder(w).Encode(map[string]any{
		"access_token": "access-" + form["client_assertion"] + form["client_secret"],
		"token_type":   "bearer",
		"expires_in":   tokenLifetimeSeconds,
	})
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

// Requests returns a copy of all recorded requests.
func (f *Fake) Requests() []map[string]string {
	f.mu.Lock()
	defer f.mu.Unlock()

	return append([]map[string]string(nil), f.requests...)
}

// LastRequest returns the most recent request, failing the test if there was none.
func (f *Fake) LastRequest(t *testing.T) map[string]string {
	t.Helper()

	requests := f.Requests()
	require.NotEmpty(t, requests)

	return requests[len(requests)-1]
}

// WriteAssertion writes content plus a trailing newline to path, like a
// projected service account token.
func WriteAssertion(t *testing.T, path, content string) {
	t.Helper()

	require.NoError(t, os.WriteFile(path, []byte(content+"\n"), 0o600))
}
