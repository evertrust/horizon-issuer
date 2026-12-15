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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/evertrust/horizon-issuer/api/v1beta1"
	"github.com/evertrust/trustcore/horizonclient"
	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const (
	principalPath  = "/api/v1/security/principals/self"
	testHorizonURL = "https://horizon.example.com"
	testAPIID      = "api-id"
	pemCertificate = "CERTIFICATE"
	pemPrivateKey  = "PRIVATE KEY"
)

// lastRequest serves a minimal principal and keeps the last request received.
type lastRequest struct {
	req *http.Request
}

func (l *lastRequest) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	l.req = r
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"identity":{"identifier":"issuer-test"}}`))
}

// passwordSecret returns an Opaque secret for the identifier testAPIID.
func passwordSecret(password string) corev1.Secret {
	return corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "horizon-credentials"},
		Type:       corev1.SecretTypeOpaque,
		Data:       map[string][]byte{"username": []byte(testAPIID), "password": []byte(password)},
	}
}

func tlsSecret(certPEM, keyPEM []byte) corev1.Secret {
	return corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "horizon-credentials"},
		Type:       corev1.SecretTypeTLS,
		Data:       map[string][]byte{corev1.TLSCertKey: certPEM, corev1.TLSPrivateKeyKey: keyPEM},
	}
}

// newClientCertificatePEM returns a throwaway self-signed client certificate
// and its private key.
func newClientCertificatePEM(t *testing.T) ([]byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "issuer test client"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: pemCertificate, Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: pemPrivateKey, Bytes: keyDER})
}

func serverCABundle(server *httptest.Server) *string {
	bundle := string(pem.EncodeToMemory(&pem.Block{Type: pemCertificate, Bytes: server.Certificate().Raw}))
	return &bundle
}

func callPrincipal(t *testing.T, spec v1beta1.IssuerSpec, secret corev1.Secret) error {
	t.Helper()
	client, err := ClientFromIssuer(logr.Discard(), &spec, secret)
	if err != nil {
		t.Fatalf("ClientFromIssuer: %v", err)
	}
	defer client.CloseIdleConnections()
	_, _, err = client.SecurityPrincipalAPI.SecurityPrincipalSelf(context.Background()).Execute()
	return err
}

func TestClientFromIssuerPasswordSecret(t *testing.T) {
	rec := &lastRequest{}
	server := httptest.NewServer(rec)
	defer server.Close()

	// The trailing slash must not end up in the request path.
	spec := v1beta1.IssuerSpec{URL: server.URL + "/"}
	if err := callPrincipal(t, spec, passwordSecret("api-key")); err != nil {
		t.Fatalf("request failed: %v", err)
	}
	if rec.req.URL.Path != principalPath {
		t.Errorf("path = %q, want %q", rec.req.URL.Path, principalPath)
	}
	if got := rec.req.Header.Get("X-Api-ID"); got != testAPIID {
		t.Errorf("X-Api-ID = %q, want %q", got, testAPIID)
	}
	if got := rec.req.Header.Get("X-Api-Key"); got != "api-key" {
		t.Errorf("X-Api-Key = %q, want api-key", got)
	}
}

func TestClientFromIssuerTLSSecret(t *testing.T) {
	rec := &lastRequest{}
	server := httptest.NewUnstartedServer(rec)
	server.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert, MinVersion: tls.VersionTLS12}
	server.StartTLS()
	defer server.Close()

	certPEM, keyPEM := newClientCertificatePEM(t)
	spec := v1beta1.IssuerSpec{URL: server.URL, CaBundle: serverCABundle(server)}
	if err := callPrincipal(t, spec, tlsSecret(certPEM, keyPEM)); err != nil {
		t.Fatalf("request failed: %v", err)
	}
	peers := rec.req.TLS.PeerCertificates
	if len(peers) == 0 || peers[0].Subject.CommonName != "issuer test client" {
		t.Fatal("the server did not receive the client certificate")
	}
}

func TestClientFromIssuerSkipTLSVerify(t *testing.T) {
	server := httptest.NewTLSServer(&lastRequest{})
	defer server.Close()

	spec := v1beta1.IssuerSpec{URL: server.URL, SkipTLSVerify: true}
	if err := callPrincipal(t, spec, passwordSecret("api-key")); err != nil {
		t.Fatalf("request failed: %v", err)
	}
}

func TestClientFromIssuerErrors(t *testing.T) {
	certPEM, keyPEM := newClientCertificatePEM(t)
	invalidBundle := "not a certificate"
	invalidProxy := "proxy.example.com:3128"

	tests := []struct {
		name       string
		spec       v1beta1.IssuerSpec
		secret     corev1.Secret
		wantErr    error
		wantSecret bool
	}{
		{
			name:   "unsupported secret type",
			spec:   v1beta1.IssuerSpec{URL: testHorizonURL},
			secret: corev1.Secret{Type: corev1.SecretTypeDockerConfigJson},
		},
		{
			name:       "opaque secret without password",
			spec:       v1beta1.IssuerSpec{URL: testHorizonURL},
			secret:     passwordSecret(""),
			wantErr:    horizonclient.ErrMissingCredentials,
			wantSecret: true,
		},
		{
			name:       "tls secret without key",
			spec:       v1beta1.IssuerSpec{URL: testHorizonURL},
			secret:     tlsSecret(certPEM, nil),
			wantErr:    horizonclient.ErrMissingCredentials,
			wantSecret: true,
		},
		{
			name:       "tls secret with a key that does not match",
			spec:       v1beta1.IssuerSpec{URL: testHorizonURL},
			secret:     tlsSecret(certPEM, []byte("not a key")),
			wantErr:    horizonclient.ErrInvalidClientCertificate,
			wantSecret: true,
		},
		{
			name:    "invalid CA bundle",
			spec:    v1beta1.IssuerSpec{URL: testHorizonURL, CaBundle: &invalidBundle},
			secret:  tlsSecret(certPEM, keyPEM),
			wantErr: horizonclient.ErrInvalidCABundle,
		},
		{
			name:    "proxy without scheme",
			spec:    v1beta1.IssuerSpec{URL: testHorizonURL, Proxy: &invalidProxy},
			secret:  passwordSecret("api-key"),
			wantErr: horizonclient.ErrInvalidProxyURL,
		},
		{
			name:    "URL without scheme",
			spec:    v1beta1.IssuerSpec{URL: "horizon.example.com"},
			secret:  passwordSecret("api-key"),
			wantErr: horizonclient.ErrUnsupportedScheme,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client, err := ClientFromIssuer(logr.Discard(), &tt.spec, tt.secret)
			if err == nil {
				t.Fatalf("ClientFromIssuer returned a client, want an error")
			}
			if client != nil {
				t.Errorf("ClientFromIssuer returned a client with the error %v", err)
			}
			if tt.wantErr != nil && !errors.Is(err, tt.wantErr) {
				t.Errorf("error = %v, want %v", err, tt.wantErr)
			}
			if tt.wantSecret && !strings.Contains(err.Error(), tt.secret.Name) {
				t.Errorf("error = %v, want it to name the secret %q", err, tt.secret.Name)
			}
		})
	}
}
