package kcsession

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/pkg/errors"
)

// maxResponseSize caps how much of a token endpoint response is read.
const maxResponseSize = 1 << 20

// Token is the response of the Keycloak token endpoint. The fields match
// gocloak's JWT struct, so migrating code only needs the type name changed.
type Token struct {
	AccessToken      string `json:"access_token"`
	IDToken          string `json:"id_token"`
	ExpiresIn        int    `json:"expires_in"`
	RefreshExpiresIn int    `json:"refresh_expires_in"`
	RefreshToken     string `json:"refresh_token"`
	TokenType        string `json:"token_type"`
	NotBeforePolicy  int    `json:"not-before-policy"`
	SessionState     string `json:"session_state"`
	Scope            string `json:"scope"`
}

// authorizationHeader returns the Authorization header value, normalizing
// Keycloak's lowercase "bearer" token type and defaulting a missing one to
// "Bearer".
func (t Token) authorizationHeader() string {
	tokenType := t.TokenType
	if tokenType == "" || strings.EqualFold(tokenType, "bearer") {
		tokenType = "Bearer"
	}

	return tokenType + " " + t.AccessToken
}

// Error is returned when the token endpoint rejects a request (RFC 6749,
// section 5.2).
type Error struct {
	StatusCode  int    `json:"-"`
	Code        string `json:"error"`
	Description string `json:"error_description"`
}

func (e *Error) Error() string {
	if e.Code == "" {
		return fmt.Sprintf("keycloak token endpoint returned status %d", e.StatusCode)
	}

	return fmt.Sprintf("keycloak token endpoint returned status %d: %s: %s", e.StatusCode, e.Code, e.Description)
}

// isInvalidClient reports whether Keycloak rejected the client authentication.
func isInvalidClient(err error) bool {
	var tokenErr *Error

	return errors.As(err, &tokenErr) && tokenErr.Code == "invalid_client"
}

func requestToken(ctx context.Context, client *http.Client, tokenURL string, form url.Values) (*Token, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, errors.Wrap(err, "could not create token request")
	}

	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return nil, errors.Wrap(err, "could not request token")
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseSize))
	if err != nil {
		return nil, errors.Wrap(err, "could not read token response")
	}

	if resp.StatusCode != http.StatusOK {
		tokenErr := &Error{StatusCode: resp.StatusCode}
		_ = json.Unmarshal(body, tokenErr) // body may not be JSON; the status code is enough then

		return nil, tokenErr
	}

	var token Token
	if err := json.Unmarshal(body, &token); err != nil {
		return nil, errors.Wrap(err, "could not decode token response")
	}

	if token.AccessToken == "" {
		return nil, errors.New("token response contains no access token")
	}

	return &token, nil
}
