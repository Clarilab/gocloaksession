// Package core holds the gocloak-version independent session logic. Each
// public package (one per supported gocloak major version) wraps a Session
// with a Client adapter for its gocloak version.
package core

import (
	"context"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/go-resty/resty/v2"
	"github.com/pkg/errors"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
)

const headerAuthorization = "Authorization"

// TokenInfo holds the JWT fields the session logic needs.
type TokenInfo struct {
	AccessToken      string
	TokenType        string
	RefreshToken     string
	ExpiresIn        int
	RefreshExpiresIn int
}

// Client adapts a specific gocloak major version. J is that version's JWT type.
type Client[J any] interface {
	LoginClient(ctx context.Context, clientID, clientSecret, realm string, scopes []string) (*J, error)
	LoginClientAssertion(ctx context.Context, clientID, assertion, realm string, scopes []string) (*J, error)
	RefreshToken(ctx context.Context, refreshToken, clientID, clientSecret, realm string) (*J, error)
	IsAccessTokenValid(ctx context.Context, accessToken, realm string) bool
	IsInvalidClient(err error) bool
	TokenInfo(token *J) TokenInfo
}

// RequestSkipper is a function signature that can be used to skip a certain
// request if needed.
type RequestSkipper func(*resty.Request) bool

// SubstringRequestSkipper is a RequestSkipper that skips a request when the
// URL of the request contains the given substring.
func SubstringRequestSkipper(subStr string) RequestSkipper {
	return func(r *resty.Request) bool {
		return strings.Contains(r.URL, subStr)
	}
}

// Session manages a Keycloak client token and keeps it valid. The exported
// fields are configuration, set by the functional options of the public
// packages.
type Session[J any] struct {
	ClientID                              string
	ClientSecret                          string
	Realm                                 string
	SkipConditions                        []RequestSkipper
	PrematureRefreshTokenRefreshThreshold int
	PrematureAccessTokenRefreshThreshold  int
	SkipRefresh                           bool
	Scopes                                []string
	ClientAssertionFile                   string

	client      Client[J]
	token       *J
	lastRequest *time.Time
}

// New returns a Session using the given gocloak adapter.
func New[J any](client Client[J], clientID, clientSecret, realm string) *Session[J] {
	return &Session[J]{
		ClientID:     clientID,
		ClientSecret: clientSecret,
		Realm:        realm,
		client:       client,
	}
}

// ForceAuthenticate authenticates against Keycloak, even if the current token
// is still valid.
func (s *Session[J]) ForceAuthenticate() error {
	return s.authenticate()
}

// ForceRefresh refreshes the token, even if the current token is still valid.
// If refreshing is disabled (SetSkipRefreshToken, WithClientAssertionFile),
// it re-authenticates instead.
func (s *Session[J]) ForceRefresh() error {
	if s.SkipRefresh {
		return s.authenticate()
	}

	return s.refreshToken()
}

// GetKeycloakAuthToken returns a valid JWT, refreshing the token or
// re-authenticating if needed.
func (s *Session[J]) GetKeycloakAuthToken() (*J, error) {
	if s.isAccessTokenValid() {
		return s.token, nil
	}

	if !s.SkipRefresh && s.isRefreshTokenValid() {
		err := s.refreshToken()
		if err == nil {
			return s.token, nil
		}
	}

	err := s.authenticate()
	if err != nil {
		return nil, err
	}

	return s.token, nil
}

// AddAuthTokenToRequest is a middleware for resty that sets the
// Authorization header on the request.
func (s *Session[J]) AddAuthTokenToRequest(_ *resty.Client, request *resty.Request) error {
	for _, shouldSkip := range s.SkipConditions {
		if shouldSkip(request) {
			return nil
		}
	}

	header, err := s.authorizationHeader()
	if err != nil {
		return err
	}

	request.Header.Set(headerAuthorization, header)

	return nil
}

// GRPCUnaryAuthenticate is a unary client interceptor that sets the
// Authorization header on gRPC requests.
func (s *Session[J]) GRPCUnaryAuthenticate() grpc.UnaryClientInterceptor {
	return func(
		ctx context.Context,
		method string,
		req, reply any,
		cc *grpc.ClientConn,
		invoker grpc.UnaryInvoker,
		opts ...grpc.CallOption,
	) error {
		header, err := s.authorizationHeader()
		if err != nil {
			return err
		}

		ctx = metadata.AppendToOutgoingContext(ctx, headerAuthorization, header)

		return invoker(ctx, method, req, reply, cc, opts...)
	}
}

// GRPCStreamAuthenticate is a stream client interceptor that sets the
// Authorization header on gRPC requests.
func (s *Session[J]) GRPCStreamAuthenticate() grpc.StreamClientInterceptor {
	return func(
		ctx context.Context,
		desc *grpc.StreamDesc,
		cc *grpc.ClientConn,
		method string,
		streamer grpc.Streamer,
		opts ...grpc.CallOption,
	) (grpc.ClientStream, error) {
		header, err := s.authorizationHeader()
		if err != nil {
			return nil, err
		}

		ctx = metadata.AppendToOutgoingContext(ctx, headerAuthorization, header)

		return streamer(ctx, desc, cc, method, opts...)
	}
}

func (s *Session[J]) authorizationHeader() (string, error) {
	token, err := s.GetKeycloakAuthToken()
	if err != nil {
		return "", err
	}

	info := s.client.TokenInfo(token)

	return parseTokenType(info.TokenType) + " " + info.AccessToken, nil
}

func (s *Session[J]) isAccessTokenValid() bool {
	if s.token == nil {
		return false
	}

	if s.lastRequest.IsZero() {
		return false
	}

	info := s.client.TokenInfo(s.token)

	sessionExpiry := info.ExpiresIn - s.PrematureAccessTokenRefreshThreshold
	if int(time.Since(*s.lastRequest).Seconds()) > sessionExpiry {
		return false
	}

	return s.client.IsAccessTokenValid(context.Background(), info.AccessToken, s.Realm)
}

func (s *Session[J]) isRefreshTokenValid() bool {
	if s.token == nil {
		return false
	}

	if s.lastRequest.IsZero() {
		return false
	}

	sessionExpiry := s.client.TokenInfo(s.token).RefreshExpiresIn - s.PrematureRefreshTokenRefreshThreshold

	return int(time.Since(*s.lastRequest).Seconds()) <= sessionExpiry
}

func (s *Session[J]) refreshToken() error {
	if s.token == nil {
		return errors.New("could not refresh keycloak-token: no token to refresh")
	}

	now := time.Now()
	s.lastRequest = &now

	jwt, err := s.client.RefreshToken(context.Background(), s.client.TokenInfo(s.token).RefreshToken, s.ClientID, s.ClientSecret, s.Realm)
	if err != nil {
		return errors.Wrap(err, "could not refresh keycloak-token")
	}

	s.token = jwt

	return nil
}

func (s *Session[J]) authenticate() error {
	now := time.Now()
	s.lastRequest = &now

	jwt, err := s.login(context.Background())
	if err != nil {
		return errors.Wrap(err, "could not login to keycloak")
	}

	s.token = jwt

	return nil
}

func (s *Session[J]) login(ctx context.Context) (*J, error) {
	if s.ClientAssertionFile == "" {
		return s.client.LoginClient(ctx, s.ClientID, s.ClientSecret, s.Realm, s.Scopes)
	}

	jwt, err := s.loginWithClientAssertion(ctx)
	if err == nil {
		slog.InfoContext(ctx, "keycloak login", slog.String("clientID", s.ClientID), slog.String("method", "client_assertion"))

		return jwt, nil
	}

	if s.ClientSecret == "" || !s.client.IsInvalidClient(err) {
		return nil, err
	}

	jwt, err = s.client.LoginClient(ctx, s.ClientID, s.ClientSecret, s.Realm, s.Scopes)
	if err != nil {
		return nil, err
	}

	slog.InfoContext(ctx, "keycloak login", slog.String("clientID", s.ClientID), slog.String("method", "client_secret_fallback"))

	return jwt, nil
}

func (s *Session[J]) loginWithClientAssertion(ctx context.Context) (*J, error) {
	assertion, err := os.ReadFile(s.ClientAssertionFile)
	if err != nil {
		return nil, errors.Wrap(err, "could not read client assertion")
	}

	return s.client.LoginClientAssertion(ctx, s.ClientID, strings.TrimSpace(string(assertion)), s.Realm, s.Scopes)
}

// parseTokenType either correct lowercase Bearer token type, or returns current value.
func parseTokenType(tokenType string) string {
	switch tokenType {
	case "bearer":
		return "Bearer"
	default:
		return tokenType
	}
}

// GrantTypeClientCredentials is the OAuth2 grant type used for client logins.
const GrantTypeClientCredentials = "client_credentials"

// ClientAssertionTypeJWTBearer is the client_assertion_type for RFC 7523 JWTs.
const ClientAssertionTypeJWTBearer = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" //nolint:gosec // URN, not a credential
