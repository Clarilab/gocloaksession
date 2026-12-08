package kcsession

import (
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/go-resty/resty/v2"
	"github.com/pkg/errors"
)

// Option configures a Session.
type Option func(*Session) error

// RequestSkipper reports whether AddAuthTokenToRequest should leave a request
// untouched.
type RequestSkipper func(*resty.Request) bool

// SubstringRequestSkipper is a RequestSkipper that skips a request when the
// URL of the request contains the given substring.
func SubstringRequestSkipper(subStr string) RequestSkipper {
	return func(r *resty.Request) bool {
		return strings.Contains(r.URL, subStr)
	}
}

// WithRequestSkipper adds a condition under which AddAuthTokenToRequest skips
// a request.
func WithRequestSkipper(requestSkipper RequestSkipper) Option {
	return func(s *Session) error {
		s.skipConditions = append(s.skipConditions, requestSkipper)

		return nil
	}
}

// WithPrematureRefreshThreshold sets how long before their expiry the access
// and refresh tokens are considered expired and get renewed.
func WithPrematureRefreshThreshold(accessToken, refreshToken time.Duration) Option {
	return func(s *Session) error {
		s.accessThreshold = accessToken
		s.refreshThreshold = refreshToken

		return nil
	}
}

// WithHTTPClient sets the HTTP client used for token requests, e.g. for custom
// TLS settings or timeouts. The default client has a 30-second timeout.
func WithHTTPClient(client *http.Client) Option {
	return func(s *Session) error {
		if client == nil {
			return errors.New("http client must not be nil")
		}

		s.httpClient = client

		return nil
	}
}

// WithSkipRefreshToken configures the session to never use the refresh token
// and always re-authenticate once the access token has expired.
func WithSkipRefreshToken() Option {
	return func(s *Session) error {
		s.skipRefresh = true

		return nil
	}
}

// WithScopes sets the scopes requested when logging in the client.
func WithScopes(scopes ...string) Option {
	return func(s *Session) error {
		s.scopes = slices.Clone(scopes)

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
func WithClientAssertionFile(path string) Option {
	return func(s *Session) error {
		s.clientAssertionFile = path
		s.skipRefresh = true

		return nil
	}
}
