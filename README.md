# gocloaksession

This client uses: [gocloak](https://github.com/Nerzal/gocloak) and [resty](https://github.com/go-resty/resty)

## Installation

```shell
go get github.com/Clarilab/gocloaksession
```

## Choosing a gocloak version

Pick the package that matches the gocloak major version you use. All packages
offer the same API; they differ only in the gocloak types (`*gocloak.JWT`,
`*gocloak.GoCloak`) they expose.

| gocloak | Import path                                     | Status         |
|---------|-------------------------------------------------|----------------|
| v15     | `github.com/Clarilab/gocloaksession/gocloakv15` | **Recommended** |
| v14     | `github.com/Clarilab/gocloaksession/gocloakv14` | Deprecated     |
| v13     | `github.com/Clarilab/gocloaksession`            | Deprecated     |

The v13 and v14 packages are deprecated. Use `gocloakv15` with gocloak v15 for
new code. For this library, migrating only means changing the import paths,
since its API is the same in all packages. Code that calls gocloak directly
(e.g. via `GetGoCloakInstance`) may need changes for gocloak's own breaking
changes, such as the `TokenOptions` fields becoming plain strings in v15.

```go
import (
	"github.com/Nerzal/gocloak/v15"
	gocloaksession "github.com/Clarilab/gocloaksession/gocloakv15"
)
```

Only the package you import is compiled into your binary. All gocloak versions
are still required by this module's `go.mod`, so they appear in your module
graph and `go.sum`.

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
