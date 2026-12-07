// Package kcsession manages a Keycloak client token and keeps it valid.
//
// Unlike the root gocloaksession package it does not depend on
// github.com/Nerzal/gocloak: it talks to the Keycloak token endpoint
// directly, so it works next to any gocloak major version (or none).
package kcsession

import (
	"context"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/go-resty/resty/v2"
	"github.com/pkg/errors"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
)

const (
	headerAuthorization = "Authorization"

	grantTypeClientCredentials   = "client_credentials"
	grantTypeRefreshToken        = "refresh_token"
	clientAssertionTypeJWTBearer = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

	defaultHTTPTimeout = 30 * time.Second
)

// Session manages a Keycloak client token and keeps it valid. It is safe for
// concurrent use.
type Session struct {
	clientID            string
	clientSecret        string
	tokenURL            string
	httpClient          *http.Client
	scopes              []string
	clientAssertionFile string
	skipRefresh         bool
	skipConditions      []RequestSkipper
	accessThreshold     time.Duration
	refreshThreshold    time.Duration

	// lock is a 1-slot semaphore instead of a sync.Mutex, so callers waiting
	// for a token request in flight can give up when their ctx ends.
	lock       chan struct{}
	token      *Token
	obtainedAt time.Time
}

// New returns a Session for the given client credentials, realm and Keycloak
// base URL (e.g. "https://keycloak.example.com"; for legacy WildFly based
// Keycloak include the "/auth" prefix).
func New(clientID, clientSecret, realm, baseURL string, options ...Option) (*Session, error) {
	s := &Session{
		clientID:     clientID,
		clientSecret: clientSecret,
		tokenURL:     strings.TrimRight(baseURL, "/") + "/realms/" + url.PathEscape(realm) + "/protocol/openid-connect/token",
		httpClient:   &http.Client{Timeout: defaultHTTPTimeout},
		lock:         make(chan struct{}, 1),
	}

	for _, option := range options {
		if err := option(s); err != nil {
			return nil, errors.Wrap(err, "error while applying option")
		}
	}

	return s, nil
}

// GetToken returns a valid token, refreshing it or re-authenticating if needed.
func (s *Session) GetToken(ctx context.Context) (Token, error) {
	if err := s.acquire(ctx); err != nil {
		return Token{}, err
	}
	defer s.release()

	if s.isAccessTokenValid() {
		return *s.token, nil
	}

	if !s.skipRefresh && s.isRefreshTokenValid() {
		if err := s.refresh(ctx); err == nil {
			return *s.token, nil
		}
	}

	if err := s.authenticate(ctx); err != nil {
		return Token{}, err
	}

	return *s.token, nil
}

// ForceAuthenticate authenticates against Keycloak, even if the current token
// is still valid.
func (s *Session) ForceAuthenticate(ctx context.Context) error {
	if err := s.acquire(ctx); err != nil {
		return err
	}
	defer s.release()

	return s.authenticate(ctx)
}

// ForceRefresh refreshes the token, even if the current token is still valid.
// If refreshing is disabled (WithSkipRefreshToken, WithClientAssertionFile)
// or Keycloak issued no refresh token, it re-authenticates instead.
func (s *Session) ForceRefresh(ctx context.Context) error {
	if err := s.acquire(ctx); err != nil {
		return err
	}
	defer s.release()

	if s.skipRefresh || (s.token != nil && s.token.RefreshToken == "") {
		return s.authenticate(ctx)
	}

	return s.refresh(ctx)
}

// acquire takes the session lock, or returns ctx's error if ctx ends first.
func (s *Session) acquire(ctx context.Context) error {
	select {
	case s.lock <- struct{}{}:
		return nil
	case <-ctx.Done():
		return errors.Wrap(ctx.Err(), "waiting for keycloak token")
	}
}

func (s *Session) release() {
	<-s.lock
}

// AddAuthTokenToRequest is a middleware for resty that sets the
// Authorization header on the request.
func (s *Session) AddAuthTokenToRequest(_ *resty.Client, request *resty.Request) error {
	for _, shouldSkip := range s.skipConditions {
		if shouldSkip(request) {
			return nil
		}
	}

	token, err := s.GetToken(request.Context())
	if err != nil {
		return err
	}

	request.Header.Set(headerAuthorization, token.authorizationHeader())

	return nil
}

// GRPCUnaryAuthenticate is a unary client interceptor that sets the
// Authorization header on gRPC requests.
func (s *Session) GRPCUnaryAuthenticate() grpc.UnaryClientInterceptor {
	return func(
		ctx context.Context,
		method string,
		req, reply any,
		cc *grpc.ClientConn,
		invoker grpc.UnaryInvoker,
		opts ...grpc.CallOption,
	) error {
		token, err := s.GetToken(ctx)
		if err != nil {
			return err
		}

		ctx = metadata.AppendToOutgoingContext(ctx, headerAuthorization, token.authorizationHeader())

		return invoker(ctx, method, req, reply, cc, opts...)
	}
}

// GRPCStreamAuthenticate is a stream client interceptor that sets the
// Authorization header on gRPC requests.
func (s *Session) GRPCStreamAuthenticate() grpc.StreamClientInterceptor {
	return func(
		ctx context.Context,
		desc *grpc.StreamDesc,
		cc *grpc.ClientConn,
		method string,
		streamer grpc.Streamer,
		opts ...grpc.CallOption,
	) (grpc.ClientStream, error) {
		token, err := s.GetToken(ctx)
		if err != nil {
			return nil, err
		}

		ctx = metadata.AppendToOutgoingContext(ctx, headerAuthorization, token.authorizationHeader())

		return streamer(ctx, desc, cc, method, opts...)
	}
}

// isAccessTokenValid checks the expiry reported by Keycloak. The signature is
// not verified: the token came straight from the token endpoint over the
// configured HTTP client, and the resource server verifies it anyway.
func (s *Session) isAccessTokenValid() bool {
	return s.token != nil && s.token.AccessToken != "" &&
		s.stillValid(s.token.ExpiresIn, s.accessThreshold)
}

func (s *Session) isRefreshTokenValid() bool {
	return s.token != nil && s.token.RefreshToken != "" &&
		s.stillValid(s.token.RefreshExpiresIn, s.refreshThreshold)
}

// stillValid reports whether a lifetime of expiresIn seconds, counted from
// when the token was requested, minus threshold has not passed yet.
func (s *Session) stillValid(expiresIn int, threshold time.Duration) bool {
	expiry := s.obtainedAt.Add(time.Duration(expiresIn)*time.Second - threshold)

	return time.Now().Before(expiry)
}

func (s *Session) refresh(ctx context.Context) error {
	if s.token == nil || s.token.RefreshToken == "" {
		return errors.New("could not refresh keycloak-token: no token to refresh")
	}

	form := url.Values{
		"grant_type":    {grantTypeRefreshToken},
		"refresh_token": {s.token.RefreshToken},
		"client_id":     {s.clientID},
	}
	if s.clientSecret != "" {
		form.Set("client_secret", s.clientSecret)
	}

	return errors.Wrap(s.storeToken(ctx, form), "could not refresh keycloak-token")
}

func (s *Session) authenticate(ctx context.Context) error {
	if s.clientAssertionFile == "" {
		return errors.Wrap(s.storeToken(ctx, s.secretForm()), "could not login to keycloak")
	}

	form, err := s.assertionForm()
	if err != nil {
		return errors.Wrap(err, "could not login to keycloak")
	}

	err = s.storeToken(ctx, form)
	if err == nil {
		slog.InfoContext(ctx, "keycloak login", slog.String("clientID", s.clientID), slog.String("method", "client_assertion"))

		return nil
	}

	if s.clientSecret == "" || !isInvalidClient(err) {
		return errors.Wrap(err, "could not login to keycloak")
	}

	if err := s.storeToken(ctx, s.secretForm()); err != nil {
		return errors.Wrap(err, "could not login to keycloak")
	}

	slog.InfoContext(ctx, "keycloak login", slog.String("clientID", s.clientID), slog.String("method", "client_secret_fallback"))

	return nil
}

func (s *Session) secretForm() url.Values {
	form := url.Values{
		"grant_type":    {grantTypeClientCredentials},
		"client_id":     {s.clientID},
		"client_secret": {s.clientSecret},
	}
	s.addScope(form)

	return form
}

// assertionForm reads the assertion file on every login, because its token is
// short-lived and rotated externally.
func (s *Session) assertionForm() (url.Values, error) {
	assertion, err := os.ReadFile(s.clientAssertionFile)
	if err != nil {
		return nil, errors.Wrap(err, "could not read client assertion")
	}

	form := url.Values{
		"grant_type":            {grantTypeClientCredentials},
		"client_assertion_type": {clientAssertionTypeJWTBearer},
		"client_assertion":      {strings.TrimSpace(string(assertion))},
	}
	if s.clientID != "" {
		form.Set("client_id", s.clientID)
	}

	s.addScope(form)

	return form, nil
}

func (s *Session) addScope(form url.Values) {
	if len(s.scopes) > 0 {
		form.Set("scope", strings.Join(s.scopes, " "))
	}
}

// storeToken requests a token and stores it on success. The request time is
// used as the start of the token lifetime, so the computed expiry errs on the
// early side.
func (s *Session) storeToken(ctx context.Context, form url.Values) error {
	requestedAt := time.Now()

	token, err := requestToken(ctx, s.httpClient, s.tokenURL, form)
	if err != nil {
		return err
	}

	s.token = token
	s.obtainedAt = requestedAt

	return nil
}
