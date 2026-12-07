package gocloaksession_test

import (
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/Clarilab/gocloaksession"
	"github.com/Clarilab/gocloaksession/internal/testkeycloak"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newAssertionSession(t *testing.T, kc *testkeycloak.Fake, secret, assertionPath string) gocloaksession.GoCloakSession {
	t.Helper()

	server := httptest.NewServer(kc)
	t.Cleanup(server.Close)

	session, err := gocloaksession.NewSession("prime_be", secret, testkeycloak.FakeRealm, server.URL,
		gocloaksession.WithClientAssertionFile(assertionPath))
	require.NoError(t, err)

	return session
}

func Test_ClientAssertion_SendsFileContent(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "token")
	testkeycloak.WriteAssertion(t, path, "jwt-1")

	kc := &testkeycloak.Fake{AcceptAssertion: "jwt-1"}
	session := newAssertionSession(t, kc, "", path)

	token, err := session.GetKeycloakAuthToken()
	require.NoError(t, err)

	assert.Equal(t, "access-jwt-1", token.AccessToken)
	req := kc.LastRequest(t)
	assert.Equal(t, "client_credentials", req["grant_type"])
	assert.Equal(t, "urn:ietf:params:oauth:client-assertion-type:jwt-bearer", req["client_assertion_type"])
	assert.Equal(t, "jwt-1", req["client_assertion"], "trailing newline must be trimmed")
	assert.Empty(t, req["client_secret"])
}

func Test_ClientAssertion_RereadsFileOnEveryLogin(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "token")
	testkeycloak.WriteAssertion(t, path, "jwt-1")

	kc := &testkeycloak.Fake{AcceptAssertion: "jwt-2"}
	session := newAssertionSession(t, kc, "", path)

	require.Error(t, session.ForceAuthenticate(), "jwt-1 is not accepted")

	testkeycloak.WriteAssertion(t, path, "jwt-2") // kubelet rotated the token
	require.NoError(t, session.ForceAuthenticate())
	assert.Equal(t, "jwt-2", kc.LastRequest(t)["client_assertion"])
}

func Test_ClientAssertion_FallsBackToSecretOnInvalidClient(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "token")
	testkeycloak.WriteAssertion(t, path, "jwt-1")

	kc := &testkeycloak.Fake{AcceptSecret: "secret"}
	session := newAssertionSession(t, kc, "secret", path)

	token, err := session.GetKeycloakAuthToken()
	require.NoError(t, err)

	assert.Equal(t, "access-secret", token.AccessToken)
	assert.Len(t, kc.Requests(), 2, "assertion first, then secret")
	assert.Equal(t, "jwt-1", kc.Requests()[0]["client_assertion"])
}

func Test_ClientAssertion_NoFallbackWithoutSecret(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "token")
	testkeycloak.WriteAssertion(t, path, "jwt-1")

	kc := &testkeycloak.Fake{AcceptSecret: "secret"}
	session := newAssertionSession(t, kc, "", path)

	_, err := session.GetKeycloakAuthToken()
	require.ErrorContains(t, err, "invalid_client")
	assert.Len(t, kc.Requests(), 1)
}

func Test_ClientAssertion_MissingFileFails(t *testing.T) {
	t.Parallel()

	kc := &testkeycloak.Fake{AcceptSecret: "secret"}
	session := newAssertionSession(t, kc, "secret", filepath.Join(t.TempDir(), "missing"))

	_, err := session.GetKeycloakAuthToken()
	require.ErrorContains(t, err, "could not read client assertion")
	assert.Empty(t, kc.Requests(), "a missing file is a deployment error, not a reason to fall back")
}

func Test_ClientAssertion_ForceRefreshReauthenticates(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "token")
	testkeycloak.WriteAssertion(t, path, "jwt-1")

	kc := &testkeycloak.Fake{AcceptAssertion: "jwt-1"}
	session := newAssertionSession(t, kc, "", path)

	require.NoError(t, session.ForceAuthenticate())
	require.NoError(t, session.ForceRefresh())

	requests := kc.Requests()
	require.Len(t, requests, 2)
	assert.Equal(t, "client_credentials", requests[1]["grant_type"], "refresh must log in again, not use the refresh token")
	assert.Equal(t, "jwt-1", requests[1]["client_assertion"])
}
