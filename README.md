# gocloaksession

> **Deprecated:** the root package `gocloaksession` is tied to gocloak v13.
> Use [`kcsession`](#without-gocloak-kcsession) instead; it offers the same
> functionality without depending on gocloak. See the migration table below.

This client uses: [gocloak](https://github.com/Nerzal/gocloak) and [resty](https://github.com/go-resty/resty)

## Installation

```shell
go get github.com/Clarilab/gocloaksession
```

## Importing

```go
import "github.com/Clarilab/gocloaksession"
```

## Features

```go
// GoCloakSession holds all callable methods
type GoCloakSession interface {
	// GetKeycloakAuthToken returns a JWT object, containing the AccessToken and more
	GetKeycloakAuthToken() (*gocloak.JWT, error)

	// Sets the Authentication Header for the response
	// Can be used as Middleware in resty
	AddAuthTokenToRequest(*resty.Client, *resty.Request) error

	// GetGoCloakInstance returns the currently used GoCloak instance.
	GetGoCloakInstance() gocloak.GoCloak

	// ForceAuthenticate ignores all checks and executes an authentication.
	ForceAuthenticate() error

	// ForceRefresh ignores all checks and executes a refresh.
	ForceRefresh() error
}

```

See https://github.com/Nerzal/gocloak/blob/main/token.go for complete JWT struct.

## Examples

```go
// Create a new session
session := NewSession(clientId, clientSecret, realm, uri)

// Authenticate or refresh the token
token, err := session.GetKeycloakAuthToken()
```

If you want to use it as middleware in resty, you can use the following example

```go
session := NewSession(clientId, clientSecret, realm, uri)

restyClient.OnBeforeRequest(session.AddAuthTokenToRequest)
```

In case you need the GoCloak instance to execute your own commands.

```go
gocloakInstance := session.GetGoCloakInstance()
```

## Without gocloak: `kcsession`

The `kcsession` package offers the same functionality without depending on
gocloak. It calls the Keycloak token endpoint directly, so it can be used next
to any gocloak major version.

```go
import "github.com/Clarilab/gocloaksession/kcsession"

session, err := kcsession.New(clientID, clientSecret, realm, uri,
	kcsession.WithScopes("openid"),
)

token, err := session.GetToken(ctx) // kcsession.Token has the same fields as gocloak.JWT

restyClient.OnBeforeRequest(session.AddAuthTokenToRequest)
grpc.NewClient(target, grpc.WithUnaryInterceptor(session.GRPCUnaryAuthenticate()))
```

A runnable example is in [`examples/kcsession`](examples/kcsession/main.go)
(`go run ./examples/kcsession` with the docker Keycloak running).

Migrating from `gocloaksession`:

| gocloaksession                     | kcsession                              |
|------------------------------------|----------------------------------------|
| `NewSession(...)`                  | `New(...)`, returns `*Session`         |
| `GetKeycloakAuthToken()`           | `GetToken(ctx)`, returns `Token` value |
| `ForceAuthenticate()`, `ForceRefresh()` | same, with a `ctx` parameter      |
| `RequestSkipperCallOption`         | `WithRequestSkipper`                   |
| `PrematureRefreshThresholdOption`  | `WithPrematureRefreshThreshold`        |
| `SetSkipRefreshToken`              | `WithSkipRefreshToken`                 |
| `WithScopes`, `WithClientAssertionFile` | same                              |
| `WithWildFlySupport(uri)`          | pass the URI including `/auth`         |
| `SetGocloak`                       | `WithHTTPClient` for transport settings |
| `GetGoCloakInstance()`             | create your own gocloak client and pass it `token.AccessToken` |

**Handling 401 responses:** `kcsession` decides whether the cached token is
still valid from its expiry time only. Unlike `gocloaksession`, it does not
verify the signature against the realm keys on every call. If a resource
server rejects the token with 401 (e.g. after the realm signing key was
rotated or the session was revoked), call `session.ForceAuthenticate(ctx)`
and retry the request once.

## Developing & Testing

For local development you need to start a docker container:

```shell
docker-compose up -d
```

To remove running docker container afterwards:

```shell
docker-compose down
```

To run the tests simply use:

```shell
make test-all
```
