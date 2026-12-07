package kcsession_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/Clarilab/gocloaksession/kcsession"
	"github.com/go-resty/resty/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeKeycloak is a token endpoint that accepts only the given assertion
// and/or secret, recording every request's form values.
type fakeKeycloak struct {
	acceptAssertion string
	acceptSecret    string
	refreshToken    string // issued on login and accepted by the refresh grant

	mu       sync.Mutex
	requests []map[string]string
}

func (f *fakeKeycloak) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/realms/test/protocol/openid-connect/token" || r.ParseForm() != nil {
		http.NotFound(w, r)

		return
	}

	form := map[string]string{}
	for k := range r.PostForm {
		form[k] = r.PostForm.Get(k)
	}

	f.mu.Lock()
	f.requests = append(f.requests, form)
	n := len(f.requests)
	f.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")

	var ok bool

	switch form["grant_type"] {
	case "refresh_token":
		ok = f.refreshToken != "" && form["refresh_token"] == f.refreshToken && form["client_secret"] == f.acceptSecret
	case "client_credentials":
		ok = (f.acceptAssertion != "" && form["client_assertion"] == f.acceptAssertion) ||
			(f.acceptSecret != "" && form["client_secret"] == f.acceptSecret)
	}

	if !ok {
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_client", "error_description": "Invalid client credentials"})

		return
	}

	_ = json.NewEncoder(w).Encode(map[string]any{
		"access_token":       "access-" + strconv.Itoa(n) + "-" + form["client_assertion"] + form["client_secret"],
		"token_type":         "bearer",
		"expires_in":         300,
		"refresh_token":      f.refreshToken,
		"refresh_expires_in": 1800,
	})
}

func (f *fakeKeycloak) recorded() []map[string]string {
	f.mu.Lock()
	defer f.mu.Unlock()

	return append([]map[string]string(nil), f.requests...)
}

func (f *fakeKeycloak) lastRequest(t *testing.T) map[string]string {
	t.Helper()

	requests := f.recorded()
	require.NotEmpty(t, requests)

	return requests[len(requests)-1]
}

func writeAssertion(t *testing.T, path, content string) {
	t.Helper()

	require.NoError(t, os.WriteFile(path, []byte(content+"\n"), 0o600))
}

func newSession(t *testing.T, kc *fakeKeycloak, secret string, options ...kcsession.Option) *kcsession.Session {
	t.Helper()

	server := httptest.NewServer(kc)
	t.Cleanup(server.Close)

	session, err := kcsession.New("prime_be", secret, "test", server.URL, options...)
	require.NoError(t, err)

	return session
}

func Test_Secret_Login(t *testing.T) {
	t.Parallel()

	kc := &fakeKeycloak{acceptSecret: "secret"}
	session := newSession(t, kc, "secret", kcsession.WithScopes("a", "b"))

	token, err := session.GetToken(t.Context())
	require.NoError(t, err)

	assert.Equal(t, "access-1-secret", token.AccessToken)
	req := kc.lastRequest(t)
	assert.Equal(t, "client_credentials", req["grant_type"])
	assert.Equal(t, "prime_be", req["client_id"])
	assert.Equal(t, "secret", req["client_secret"])
	assert.Equal(t, "a b", req["scope"])
}

func Test_Secret_LoginFails(t *testing.T) {
	t.Parallel()

	kc := &fakeKeycloak{acceptSecret: "secret"}
	session := newSession(t, kc, "wrong")

	_, err := session.GetToken(t.Context())

	var tokenErr *kcsession.Error
	require.ErrorAs(t, err, &tokenErr)
	assert.Equal(t, http.StatusUnauthorized, tokenErr.StatusCode)
	assert.Equal(t, "invalid_client", tokenErr.Code)
}

func Test_ReusesValidToken(t *testing.T) {
	t.Parallel()

	kc := &fakeKeycloak{acceptSecret: "secret"}
	session := newSession(t, kc, "secret")

	first, err := session.GetToken(t.Context())
	require.NoError(t, err)

	second, err := session.GetToken(t.Context())
	require.NoError(t, err)

	assert.Equal(t, first.AccessToken, second.AccessToken)
	assert.Len(t, kc.recorded(), 1)
}

func Test_RefreshesExpiredAccessToken(t *testing.T) {
	t.Parallel()

	kc := &fakeKeycloak{acceptSecret: "secret", refreshToken: "refresh-1"}
	// The access token (300s) counts as expired right away, the refresh token (1800s) does not.
	session := newSession(t, kc, "secret", kcsession.WithPrematureRefreshThreshold(time.Hour, 0))

	_, err := session.GetToken(t.Context())
	require.NoError(t, err)

	token, err := session.GetToken(t.Context())
	require.NoError(t, err)

	assert.Equal(t, "access-2-secret", token.AccessToken)
	req := kc.lastRequest(t)
	assert.Equal(t, "refresh_token", req["grant_type"])
	assert.Equal(t, "refresh-1", req["refresh_token"])
}

func Test_SkipRefreshToken_Reauthenticates(t *testing.T) {
	t.Parallel()

	kc := &fakeKeycloak{acceptSecret: "secret", refreshToken: "refresh-1"}
	session := newSession(t, kc, "secret",
		kcsession.WithPrematureRefreshThreshold(time.Hour, 0),
		kcsession.WithSkipRefreshToken())

	_, err := session.GetToken(t.Context())
	require.NoError(t, err)

	_, err = session.GetToken(t.Context())
	require.NoError(t, err)

	assert.Equal(t, "client_credentials", kc.lastRequest(t)["grant_type"])
}

func Test_FailedRefresh_FallsBackToLogin(t *testing.T) {
	t.Parallel()

	kc := &fakeKeycloak{acceptSecret: "secret", refreshToken: "refresh-1"}
	session := newSession(t, kc, "secret", kcsession.WithPrematureRefreshThreshold(time.Hour, 0))

	_, err := session.GetToken(t.Context())
	require.NoError(t, err)

	kc.mu.Lock()
	kc.refreshToken = "revoked"
	kc.mu.Unlock()

	token, err := session.GetToken(t.Context())
	require.NoError(t, err)

	assert.Equal(t, "access-3-secret", token.AccessToken)
	requests := kc.recorded()
	assert.Equal(t, "refresh_token", requests[1]["grant_type"])
	assert.Equal(t, "client_credentials", requests[2]["grant_type"])
}

func Test_ForceRefresh_WithoutToken(t *testing.T) {
	t.Parallel()

	session := newSession(t, &fakeKeycloak{}, "secret")

	require.Error(t, session.ForceRefresh(t.Context()))
}

func Test_ConcurrentGetToken_LogsInOnce(t *testing.T) {
	t.Parallel()

	kc := &fakeKeycloak{acceptSecret: "secret"}
	session := newSession(t, kc, "secret")

	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			_, err := session.GetToken(context.Background())
			assert.NoError(t, err)
		})
	}

	wg.Wait()

	assert.Len(t, kc.recorded(), 1)
}

func Test_AddAuthTokenToRequest(t *testing.T) {
	t.Parallel()

	kc := &fakeKeycloak{acceptSecret: "secret"}
	session := newSession(t, kc, "secret", kcsession.WithRequestSkipper(kcsession.SubstringRequestSkipper("/public")))

	client := resty.New()

	req := client.R()
	req.URL = "http://example.invalid/api"
	require.NoError(t, session.AddAuthTokenToRequest(client, req))
	assert.Equal(t, "Bearer access-1-secret", req.Header.Get("Authorization"))

	skipped := client.R()
	skipped.URL = "http://example.invalid/public/x"
	require.NoError(t, session.AddAuthTokenToRequest(client, skipped))
	assert.Empty(t, skipped.Header.Get("Authorization"))
}

func Test_ClientAssertion_SendsFileContent(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "token")
	writeAssertion(t, path, "jwt-1")

	kc := &fakeKeycloak{acceptAssertion: "jwt-1"}
	session := newSession(t, kc, "", kcsession.WithClientAssertionFile(path))

	token, err := session.GetToken(t.Context())
	require.NoError(t, err)

	assert.Equal(t, "access-1-jwt-1", token.AccessToken)
	req := kc.lastRequest(t)
	assert.Equal(t, "client_credentials", req["grant_type"])
	assert.Equal(t, "urn:ietf:params:oauth:client-assertion-type:jwt-bearer", req["client_assertion_type"])
	assert.Equal(t, "jwt-1", req["client_assertion"], "trailing newline must be trimmed")
	assert.Empty(t, req["client_secret"])
}

func Test_ClientAssertion_RereadsFileOnEveryLogin(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "token")
	writeAssertion(t, path, "jwt-1")

	kc := &fakeKeycloak{acceptAssertion: "jwt-2"}
	session := newSession(t, kc, "", kcsession.WithClientAssertionFile(path))

	require.Error(t, session.ForceAuthenticate(t.Context()), "jwt-1 is not accepted")

	writeAssertion(t, path, "jwt-2") // kubelet rotated the token
	require.NoError(t, session.ForceAuthenticate(t.Context()))
	assert.Equal(t, "jwt-2", kc.lastRequest(t)["client_assertion"])
}

func Test_ClientAssertion_FallsBackToSecretOnInvalidClient(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "token")
	writeAssertion(t, path, "jwt-1")

	kc := &fakeKeycloak{acceptSecret: "secret"}
	session := newSession(t, kc, "secret", kcsession.WithClientAssertionFile(path))

	token, err := session.GetToken(t.Context())
	require.NoError(t, err)

	assert.Equal(t, "access-2-secret", token.AccessToken)
	requests := kc.recorded()
	assert.Len(t, requests, 2, "assertion first, then secret")
	assert.Equal(t, "jwt-1", requests[0]["client_assertion"])
}

func Test_ClientAssertion_NoFallbackWithoutSecret(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "token")
	writeAssertion(t, path, "jwt-1")

	kc := &fakeKeycloak{acceptSecret: "secret"}
	session := newSession(t, kc, "", kcsession.WithClientAssertionFile(path))

	_, err := session.GetToken(t.Context())
	require.ErrorContains(t, err, "invalid_client")
	assert.Len(t, kc.recorded(), 1)
}

func Test_ClientAssertion_MissingFileFails(t *testing.T) {
	t.Parallel()

	kc := &fakeKeycloak{acceptSecret: "secret"}
	session := newSession(t, kc, "secret", kcsession.WithClientAssertionFile(filepath.Join(t.TempDir(), "missing")))

	_, err := session.GetToken(t.Context())
	require.ErrorContains(t, err, "could not read client assertion")
	assert.Empty(t, kc.recorded(), "a missing file is a deployment error, not a reason to fall back")
}

func Test_WaitingCaller_GivesUpWhenContextEnds(t *testing.T) {
	t.Parallel()

	started := make(chan struct{})
	unblock := make(chan struct{})

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(started)
		<-unblock // Keycloak hangs until the test releases it

		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"x","token_type":"bearer","expires_in":300}`))
	}))
	t.Cleanup(server.Close)

	session, err := kcsession.New("prime_be", "secret", "test", server.URL)
	require.NoError(t, err)

	firstDone := make(chan error, 1)
	go func() {
		_, err := session.GetToken(context.Background())
		firstDone <- err
	}()

	<-started // the first caller now holds the lock

	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()

	begin := time.Now()
	_, err = session.GetToken(ctx)

	require.ErrorIs(t, err, context.DeadlineExceeded)
	assert.Less(t, time.Since(begin), time.Second, "waiting caller must not block until the first request finishes")

	close(unblock)
	require.NoError(t, <-firstDone)
}

func Test_ForceRefresh_WithoutRefreshToken_Reauthenticates(t *testing.T) {
	t.Parallel()

	kc := &fakeKeycloak{acceptSecret: "secret"} // issues no refresh token, like Keycloak's default
	session := newSession(t, kc, "secret")

	require.NoError(t, session.ForceAuthenticate(t.Context()))
	require.NoError(t, session.ForceRefresh(t.Context()))

	requests := kc.recorded()
	require.Len(t, requests, 2)
	assert.Equal(t, "client_credentials", requests[1]["grant_type"])
}

func Test_MissingTokenType_DefaultsToBearer(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"x","expires_in":300}`))
	}))
	t.Cleanup(server.Close)

	session, err := kcsession.New("prime_be", "secret", "test", server.URL)
	require.NoError(t, err)

	client := resty.New()
	req := client.R()
	require.NoError(t, session.AddAuthTokenToRequest(client, req))

	assert.Equal(t, "Bearer x", req.Header.Get("Authorization"))
}
