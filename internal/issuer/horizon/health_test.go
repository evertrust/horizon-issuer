/*
Copyright 2025 EVERTRUST

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package horizon

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/evertrust/horizon-issuer/api/v1beta1"
	"github.com/evertrust/trustcore/horizonclient"
	"github.com/go-logr/logr"
)

// clearProxyEnv keeps the proxy of the environment away from the test server.
func clearProxyEnv(t *testing.T) {
	t.Helper()
	for _, name := range []string{"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy"} {
		t.Setenv(name, "")
	}
}

// healthChecker returns a health checker of an issuer whose Horizon is url.
func healthChecker(t *testing.T, url string) *HorizonHealthChecker {
	t.Helper()
	checker, err := HealthCheckerFromIssuer(logr.Discard(), &v1beta1.IssuerSpec{URL: url}, passwordSecret("secret"))
	if err != nil {
		t.Fatalf("HealthCheckerFromIssuer: %v", err)
	}
	return checker
}

// horizonAnswering starts a fake Horizon that answers every request with
// status, contentType and body.
func horizonAnswering(t *testing.T, status int, contentType, body string) *httptest.Server {
	t.Helper()
	clearProxyEnv(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if contentType != "" {
			w.Header().Set("Content-Type", contentType)
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(server.Close)
	return server
}

func TestHealthCheckSuccess(t *testing.T) {
	clearProxyEnv(t)
	rec := &lastRequest{}
	server := httptest.NewServer(rec)
	t.Cleanup(server.Close)

	if err := healthChecker(t, server.URL).Check(context.Background()); err != nil {
		t.Fatalf("Check: %v", err)
	}
	if rec.req == nil || rec.req.Method != http.MethodGet || rec.req.URL.Path != principalPath {
		t.Fatalf("request = %v, want GET %s", rec.req, principalPath)
	}
	if got := rec.req.Header.Get("X-API-ID"); got != testAPIID {
		t.Errorf("X-API-ID = %q, want %q: the credentials of the issuer are not sent", got, testAPIID)
	}
}

func TestHealthCheckNoPrincipal(t *testing.T) {
	tests := []struct {
		name   string
		status int
	}{
		{"200 without body", http.StatusOK},
		{"204", http.StatusNoContent},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := horizonAnswering(t, tt.status, "application/json", "")

			err := healthChecker(t, server.URL).Check(context.Background())
			if !errors.Is(err, horizonclient.ErrNoPrincipal) {
				t.Fatalf("Check error = %v, want ErrNoPrincipal", err)
			}
			if !strings.Contains(err.Error(), "URL") {
				t.Errorf("Check error = %q, want a hint about the URL", err)
			}
		})
	}
}

func TestHealthCheckAuthRefused(t *testing.T) {
	tests := []struct {
		name   string
		status int
		body   string
	}{
		{"401", http.StatusUnauthorized, `{"error":"SEC-AUTH-001","message":"Authentication failed"}`},
		{"403", http.StatusForbidden, `{"error":"SEC-PERM-001","message":"Permission denied"}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := horizonAnswering(t, tt.status, "application/problem+json", tt.body)

			err := healthChecker(t, server.URL).Check(context.Background())
			if !errors.Is(err, horizonclient.ErrAuthRefused) {
				t.Fatalf("Check error = %v, want ErrAuthRefused", err)
			}
			if errors.Is(err, horizonclient.ErrUnreachable) {
				t.Errorf("Check error = %v, want ErrAuthRefused only", err)
			}
		})
	}
}

func TestHealthCheckServerError(t *testing.T) {
	server := horizonAnswering(t, http.StatusInternalServerError, "application/problem+json",
		`{"error":"ERR","message":"boom"}`)

	err := healthChecker(t, server.URL).Check(context.Background())
	if !errors.Is(err, horizonclient.ErrPingFailed) {
		t.Fatalf("Check error = %v, want ErrPingFailed", err)
	}
}

func TestHealthCheckUnreachable(t *testing.T) {
	clearProxyEnv(t)
	server := httptest.NewServer(http.NotFoundHandler())
	url := server.URL
	server.Close()

	err := healthChecker(t, url).Check(context.Background())
	if !errors.Is(err, horizonclient.ErrUnreachable) {
		t.Fatalf("Check error = %v, want ErrUnreachable", err)
	}
	if errors.Is(err, horizonclient.ErrAuthRefused) {
		t.Errorf("Check error = %v, want ErrUnreachable only", err)
	}
}

func TestHealthCheckUsesContext(t *testing.T) {
	rec := &lastRequest{}
	clearProxyEnv(t)
	server := httptest.NewServer(rec)
	t.Cleanup(server.Close)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	err := healthChecker(t, server.URL).Check(ctx)
	if !errors.Is(err, horizonclient.ErrUnreachable) || !errors.Is(err, context.Canceled) {
		t.Fatalf("Check error = %v, want ErrUnreachable and context.Canceled", err)
	}
	if rec.req != nil {
		t.Errorf("request sent with a canceled context")
	}
}

func TestHealthCheckNoClient(t *testing.T) {
	err := (&HorizonHealthChecker{}).Check(context.Background())
	if !errors.Is(err, horizonclient.ErrNoClient) {
		t.Fatalf("Check error = %v, want ErrNoClient", err)
	}
}
