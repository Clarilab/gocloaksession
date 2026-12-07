package kcsession_test

import (
	"testing"
	"time"

	"github.com/Clarilab/gocloaksession/kcsession"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Integration tests run against the Keycloak from docker-compose.yml.
const (
	keycloakURL          = "http://localhost:8080"
	keycloakRealm        = "gocloak"
	keycloakClientID     = "gocloak"
	keycloakClientSecret = "gocloak-secret"
)

func newKeycloakSession(t *testing.T, options ...kcsession.Option) *kcsession.Session {
	t.Helper()

	session, err := kcsession.New(keycloakClientID, keycloakClientSecret, keycloakRealm, keycloakURL, options...)
	require.NoError(t, err)

	return session
}

func Test_Integration_GetToken(t *testing.T) {
	t.Parallel()

	session := newKeycloakSession(t)

	token, err := session.GetToken(t.Context())
	require.NoError(t, err)

	assert.NotEmpty(t, token.AccessToken)
	assert.NotEmpty(t, token.RefreshToken)
	assert.Positive(t, token.ExpiresIn)
}

func Test_Integration_GetToken_StillValid(t *testing.T) {
	t.Parallel()

	session := newKeycloakSession(t)

	oldToken, err := session.GetToken(t.Context())
	require.NoError(t, err)

	newToken, err := session.GetToken(t.Context())
	require.NoError(t, err)

	assert.Equal(t, oldToken.AccessToken, newToken.AccessToken)
}

func Test_Integration_GetToken_RefreshesExpiredAccessToken(t *testing.T) {
	t.Parallel()

	// Treats every access token as expired, so the second call must use the refresh token.
	session := newKeycloakSession(t, kcsession.WithPrematureRefreshThreshold(24*time.Hour, 0))

	oldToken, err := session.GetToken(t.Context())
	require.NoError(t, err)

	newToken, err := session.GetToken(t.Context())
	require.NoError(t, err)

	assert.NotEqual(t, oldToken.AccessToken, newToken.AccessToken)
}

func Test_Integration_ForceRefresh(t *testing.T) {
	t.Parallel()

	session := newKeycloakSession(t)

	require.NoError(t, session.ForceAuthenticate(t.Context()))

	oldToken, err := session.GetToken(t.Context())
	require.NoError(t, err)

	require.NoError(t, session.ForceRefresh(t.Context()))

	newToken, err := session.GetToken(t.Context())
	require.NoError(t, err)

	assert.NotEqual(t, oldToken.AccessToken, newToken.AccessToken)
}

func Test_Integration_WrongSecret(t *testing.T) {
	t.Parallel()

	session, err := kcsession.New(keycloakClientID, "wrong", keycloakRealm, keycloakURL)
	require.NoError(t, err)

	_, err = session.GetToken(t.Context())

	var tokenErr *kcsession.Error
	require.ErrorAs(t, err, &tokenErr)
	assert.Equal(t, "unauthorized_client", tokenErr.Code)
}
