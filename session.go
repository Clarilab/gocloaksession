package gocloaksession

import (
	"context"
	"strings"
	"time"

	"github.com/Clarilab/gocloaksession/internal/core"
	"github.com/Nerzal/gocloak/v13"
	"github.com/pkg/errors"
)

// FunctionalOption configures a Session
type FunctionalOption func(*goCloakSession) error

// RequestSkipper is a function signature that can be used to skip a certain
// request if needed.
type RequestSkipper = core.RequestSkipper

// SubstringRequestSkipper is a RequestSkipper that skips a request when the
// URL of the request contains the given substring
func SubstringRequestSkipper(subStr string) RequestSkipper {
	return core.SubstringRequestSkipper(subStr)
}

// RequestSkipperCallOption appends a RequestSkipper to the skipConditions
func RequestSkipperCallOption(requestSkipper RequestSkipper) FunctionalOption {
	return func(gcs *goCloakSession) error {
		gcs.SkipConditions = append(gcs.SkipConditions, requestSkipper)

		return nil
	}
}

// PrematureRefreshThresholdOption sets how long before their expiry the access
// and refresh tokens are considered expired and get renewed
func PrematureRefreshThresholdOption(accessToken, refreshToken time.Duration) FunctionalOption {
	return func(gcs *goCloakSession) error {
		gcs.PrematureRefreshTokenRefreshThreshold = int(refreshToken.Seconds())
		gcs.PrematureAccessTokenRefreshThreshold = int(accessToken.Seconds())

		return nil
	}
}

// WithWildFlySupport initializes gocloak client with legacy wildfly support.
func WithWildFlySupport(uri string) FunctionalOption {
	return func(gcs *goCloakSession) error {
		gcs.client.gocloak = gocloak.NewClient(uri, gocloak.SetLegacyWildFlySupport())

		return nil
	}
}

// SetGocloak manually sets the GoCloak client.
func SetGocloak(gc *gocloak.GoCloak) FunctionalOption {
	return func(gcs *goCloakSession) error {
		gcs.client.gocloak = gc

		return nil
	}
}

// SetSkipRefreshToken configures the session to never use the refresh token
// and always re-authenticate once the access token has expired.
func SetSkipRefreshToken() FunctionalOption {
	return func(gcs *goCloakSession) error {
		gcs.SkipRefresh = true

		return nil
	}
}

// WithScopes sets the scopes requested when logging in the client.
func WithScopes(scopes ...string) FunctionalOption {
	return func(gcs *goCloakSession) error {
		gcs.Scopes = scopes

		return nil
	}
}

// WithClientAssertionFile authenticates with the JWT stored at path
// (client_assertion, RFC 7523) instead of the client secret. The file is read
// on every login because its token is short-lived and rotated externally,
// e.g. a Kubernetes projected service account token. Refreshing is disabled,
// since a refresh would need the assertion too; an expired access token
// triggers a new login instead. If a client secret is set as well, it is used
// as fallback when Keycloak rejects the assertion with invalid_client.
func WithClientAssertionFile(path string) FunctionalOption {
	return func(gcs *goCloakSession) error {
		gcs.ClientAssertionFile = path
		gcs.SkipRefresh = true

		return nil
	}
}

type goCloakSession struct {
	*core.Session[gocloak.JWT]

	client *client
}

// NewSession returns a new GoCloakSession for the given client credentials,
// realm and Keycloak URI
func NewSession(clientID, clientSecret, realm, uri string, option ...FunctionalOption) (GoCloakSession, error) {
	c := &client{gocloak: gocloak.NewClient(uri)}
	session := &goCloakSession{
		Session: core.New[gocloak.JWT](c, clientID, clientSecret, realm),
		client:  c,
	}

	for _, option := range option {
		err := option(session)
		if err != nil {
			return nil, errors.Wrap(err, "error while applying option")
		}
	}

	return session, nil
}

// GetGoCloakInstance returns the underlying GoCloak client.
func (s *goCloakSession) GetGoCloakInstance() *gocloak.GoCloak {
	return s.client.gocloak
}

// client adapts gocloak v13 to core.Client.
type client struct {
	gocloak *gocloak.GoCloak
}

func (c *client) LoginClient(ctx context.Context, clientID, clientSecret, realm string, scopes []string) (*gocloak.JWT, error) {
	return c.gocloak.LoginClient(ctx, clientID, clientSecret, realm, scopes...)
}

func (c *client) LoginClientAssertion(ctx context.Context, clientID, assertion, realm string, scopes []string) (*gocloak.JWT, error) {
	options := gocloak.TokenOptions{
		GrantType:           new(core.GrantTypeClientCredentials),
		ClientAssertionType: new(core.ClientAssertionTypeJWTBearer),
		ClientAssertion:     new(assertion),
	}
	if clientID != "" {
		options.ClientID = new(clientID)
	}

	if len(scopes) > 0 {
		options.Scope = new(strings.Join(scopes, " "))
	}

	return c.gocloak.GetToken(ctx, realm, options)
}

func (c *client) RefreshToken(ctx context.Context, refreshToken, clientID, clientSecret, realm string) (*gocloak.JWT, error) {
	return c.gocloak.RefreshToken(ctx, refreshToken, clientID, clientSecret, realm)
}

func (c *client) IsAccessTokenValid(ctx context.Context, accessToken, realm string) bool {
	token, _, err := c.gocloak.DecodeAccessToken(ctx, accessToken, realm)

	return err == nil && token.Valid
}

// IsInvalidClient reports whether Keycloak rejected the client authentication.
func (*client) IsInvalidClient(err error) bool {
	var apiErr *gocloak.APIError

	return errors.As(err, &apiErr) && strings.Contains(apiErr.Message, "invalid_client")
}

func (*client) TokenInfo(token *gocloak.JWT) core.TokenInfo {
	return core.TokenInfo{
		AccessToken:      token.AccessToken,
		TokenType:        token.TokenType,
		RefreshToken:     token.RefreshToken,
		ExpiresIn:        token.ExpiresIn,
		RefreshExpiresIn: token.RefreshExpiresIn,
	}
}
