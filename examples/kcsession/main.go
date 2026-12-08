// Command kcsession shows how to use the gocloak-free kcsession package.
//
// By default it uses the local test Keycloak from docker-compose.yml:
//
//	docker compose up -d --wait
//	go run ./examples/kcsession
//
// Set KEYCLOAK_URL, KEYCLOAK_REALM, KEYCLOAK_CLIENT_ID and
// KEYCLOAK_CLIENT_SECRET to run it against another Keycloak.
package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"time"

	"github.com/Clarilab/gocloaksession/kcsession"
	"github.com/go-resty/resty/v2"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	if err := run(ctx); err != nil {
		log.Fatal(err)
	}
}

func run(ctx context.Context) error {
	keycloakURL := env("KEYCLOAK_URL", "http://localhost:8080")
	realm := env("KEYCLOAK_REALM", "gocloak")

	// 1. Create the session. No request is sent yet; the first login happens
	//    lazily on the first GetToken call.
	session, err := kcsession.New(
		env("KEYCLOAK_CLIENT_ID", "gocloak"),
		env("KEYCLOAK_CLIENT_SECRET", "gocloak-secret"), // test secret from testdata/gocloak-realm.json
		realm,
		keycloakURL,
		kcsession.WithScopes("openid"),
		// Renew tokens 10s before they expire, so they don't run out in flight.
		kcsession.WithPrematureRefreshThreshold(10*time.Second, 10*time.Second),
		// In Kubernetes, authenticate with the projected service account token
		// instead of the secret:
		// kcsession.WithClientAssertionFile("/var/run/secrets/tokens/keycloak"),
	)
	if err != nil {
		return fmt.Errorf("create session: %w", err)
	}

	// 2. Get a token directly. Repeated calls return the cached token until it
	//    expires, then refresh it or log in again.
	token, err := session.GetToken(ctx)
	if err != nil {
		return fmt.Errorf("get token: %w", err)
	}

	fmt.Printf("got %s token, expires in %ds\n", token.TokenType, token.ExpiresIn)

	// 3. Use the session as resty middleware: every request gets a valid
	//    Authorization header. Here it calls Keycloak's userinfo endpoint, which
	//    requires a valid access token.
	restyClient := resty.New().
		SetBaseURL(keycloakURL).
		OnBeforeRequest(session.AddAuthTokenToRequest)

	var userInfo map[string]any

	resp, err := restyClient.R().
		SetContext(ctx).
		SetResult(&userInfo).
		Get("/realms/" + realm + "/protocol/openid-connect/userinfo")
	if err != nil {
		return fmt.Errorf("call userinfo: %w", err)
	}

	if resp.IsError() {
		return fmt.Errorf("call userinfo: %s", resp.Status())
	}

	fmt.Printf("userinfo for service account: %v\n", userInfo["preferred_username"])

	// 4. Use the session as gRPC interceptors: every call gets a valid
	//    Authorization metadata entry. grpc.NewClient connects lazily, so this
	//    example only shows the wiring and does not call a server.
	conn, err := grpc.NewClient("localhost:50051",
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithUnaryInterceptor(session.GRPCUnaryAuthenticate()),
		grpc.WithStreamInterceptor(session.GRPCStreamAuthenticate()),
	)
	if err != nil {
		return fmt.Errorf("create grpc client: %w", err)
	}
	defer conn.Close()

	// 5. Need gocloak for admin API calls? Use any gocloak version and pass it
	//    the access token, e.g. with gocloak v15:
	//
	//	gc := gocloak.NewClient(keycloakURL)
	//	token, _ := session.GetToken(ctx)
	//	users, err := gc.GetUsers(ctx, token.AccessToken, realm, gocloak.GetUsersParams{})

	return nil
}

func env(key, fallback string) string {
	if value, ok := os.LookupEnv(key); ok {
		return value
	}

	return fallback
}
