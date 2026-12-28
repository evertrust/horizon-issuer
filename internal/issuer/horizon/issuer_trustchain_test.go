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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"strings"
	"testing"
	"time"

	cmutil "github.com/cert-manager/cert-manager/pkg/api/util"
	cmapi "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	cmmeta "github.com/cert-manager/cert-manager/pkg/apis/meta/v1"
	"github.com/evertrust/horizon-go/v2/models"
	"github.com/evertrust/trustcore/horizonrequest"
	"github.com/evertrust/trustcore/trustchain"
)

// testChain is a throwaway PKI, each certificate in PEM: a root CA, an intermediate CA the
// root issued, a leaf the intermediate issued, and a leaf that issued itself.
type testChain struct {
	root, intermediate, leaf, selfSignedLeaf string
}

func newTestChain(t *testing.T) testChain {
	t.Helper()
	serial := int64(0)
	issue := func(commonName string, isCA bool, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey, string) {
		t.Helper()
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("generate key: %v", err)
		}
		serial++
		template := &x509.Certificate{
			SerialNumber:          big.NewInt(serial),
			Subject:               pkix.Name{CommonName: commonName},
			NotBefore:             time.Now().Add(-time.Hour),
			NotAfter:              time.Now().Add(time.Hour),
			BasicConstraintsValid: true,
			IsCA:                  isCA,
		}
		if isCA {
			template.KeyUsage = x509.KeyUsageCertSign
		}
		if parent == nil {
			parent, parentKey = template, key
		}
		der, err := x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, parentKey)
		if err != nil {
			t.Fatalf("create certificate: %v", err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatalf("parse certificate: %v", err)
		}
		return cert, key, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	}

	root, rootKey, rootPEM := issue("Test Root CA", true, nil, nil)
	intermediate, intermediateKey, intermediatePEM := issue("Test Intermediate CA", true, root, rootKey)
	_, _, leafPEM := issue("leaf.example.com", false, intermediate, intermediateKey)
	_, _, selfSignedPEM := issue("self-signed.example.com", false, nil, nil)
	return testChain{root: rootPEM, intermediate: intermediatePEM, leaf: leafPEM, selfSignedLeaf: selfSignedPEM}
}

// chainEntry is a certificate of a trust chain as Horizon returns it. selfSigned is the flag
// Horizon sets, which the issuer no longer reads: the root is detected from the certificate.
type chainEntry struct {
	pem        string
	selfSigned bool
}

func trustchainResponse(entries ...chainEntry) string {
	items := make([]string, 0, len(entries))
	for _, entry := range entries {
		pemValue, _ := json.Marshal(entry.pem)
		selfSigned := "false"
		if entry.selfSigned {
			selfSigned = "true"
		}
		items = append(items, `{"certificateSHAOneThumbprint":"sha1","certificateThumbprint":"sha256","dn":"CN=test","dnElements":[],
			"extendedKeyUsages":[],"isExtendedKeyUsagesCritical":false,"isKeyUsagesCritical":false,"issuerDn":"CN=ca",
			"keyType":"ec-256","keyUsages":[],"notAfter":1,"notBefore":1,"pem":`+string(pemValue)+`,
			"publicKeyThumbprint":"pk","selfSigned":`+selfSigned+`,"signingAlgorithm":"sha256WithECDSA","subjectKeyIdentifier":"ski"}`)
	}
	return "[" + strings.Join(items, ",") + "]"
}

// trustchainServer serves the Horizon trust chain API. It answers status with body when the
// request asks for the chain of wantCertificate in leaf-to-root order, and 404 otherwise.
func trustchainServer(t *testing.T, wantCertificate string, status int, body string) http.Handler {
	t.Helper()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/rfc5280/tc" {
			http.NotFound(w, r)
			return
		}
		if got := r.URL.Query().Get("order"); got != "ltr" {
			t.Errorf("trust chain order = %q, want ltr", got)
		}
		file, _, err := r.FormFile("x509")
		if err != nil {
			t.Errorf("read x509 form file: %v", err)
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		sent, _ := io.ReadAll(file)
		if string(sent) != wantCertificate {
			t.Errorf("trust chain asked for %q, want the issued certificate", sent)
		}
		if status == http.StatusOK {
			w.Header().Set("Content-Type", "application/json")
		} else {
			w.Header().Set("Content-Type", "application/problem+json")
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	})
}

// completedRequest is a completed enroll request, read from Horizon, that holds certificate.
func completedRequest(t *testing.T, certificate *models.Certificate) horizonrequest.Request {
	t.Helper()
	request, err := supportedRequest(horizonrequest.FromGet(&models.RequestGet200Response{
		WebRAEnrollRequestOnGetResponse: &models.WebRAEnrollRequestOnGetResponse{
			Id:          legacyRequestId,
			Module:      string(models.MODULE_WEBRA),
			Workflow:    string(models.WORKFLOW_ENROLL),
			Status:      models.REQUESTSTATUS_COMPLETED,
			Certificate: *models.NewNullableCertificate(certificate),
		},
	}))
	if err != nil {
		t.Fatal(err)
	}
	return request
}

func issuedCertificate(certificatePem string) *models.Certificate {
	return models.NewCertificate("issued-certificate-id", certificatePem, "CN=test", false, "holder", "CN=ca", "ec-256",
		[]models.CertificateMetadata{}, "webra", 1, 1, "pk", false, false, "01", "sha256WithECDSA", []models.SubjectAlternateName{}, "sha256")
}

func TestHandleCompletedRequestWithoutCertificate(t *testing.T) {
	issuer, _ := newIssuerForServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("unexpected call to Horizon: %s %s", r.Method, r.URL.Path)
		http.NotFound(w, r)
	}))
	certificateRequest := legacyCertificateRequest()

	_, err := issuer.handleCompletedRequest(completedRequest(t, nil), certificateRequest)
	if !errors.Is(err, horizonrequest.ErrMissingCertificate) {
		t.Fatalf("handleCompletedRequest() error = %v, want %v", err, horizonrequest.ErrMissingCertificate)
	}
	if ready := cmutil.GetCertificateRequestCondition(certificateRequest, cmapi.CertificateRequestConditionReady); ready != nil {
		t.Errorf("Ready condition = %+v, want none so that the request is retried", ready)
	}
}

func TestHandleCompletedRequestStoresTheTrustChain(t *testing.T) {
	chain := newTestChain(t)

	tests := []struct {
		name            string
		issued          string
		status          int
		response        string
		wantCertificate string
		wantCA          string
		wantErr         error
	}{
		{
			name:            "leaf, intermediate and root",
			issued:          chain.leaf,
			response:        trustchainResponse(chainEntry{chain.leaf, false}, chainEntry{chain.intermediate, false}, chainEntry{chain.root, true}),
			wantCertificate: chain.leaf + "\n" + chain.intermediate + "\n",
			wantCA:          chain.root,
		},
		{
			name:            "root found from the certificate when Horizon does not flag it self-signed",
			issued:          chain.leaf,
			response:        trustchainResponse(chainEntry{chain.leaf, false}, chainEntry{chain.intermediate, false}, chainEntry{chain.root, false}),
			wantCertificate: chain.leaf + "\n" + chain.intermediate + "\n",
			wantCA:          chain.root,
		},
		{
			name:            "intermediate not taken for the root when Horizon flags it self-signed",
			issued:          chain.leaf,
			response:        trustchainResponse(chainEntry{chain.leaf, false}, chainEntry{chain.intermediate, true}),
			wantCertificate: chain.leaf + "\n" + chain.intermediate,
		},
		{
			name:            "self-signed leaf alone",
			issued:          chain.selfSignedLeaf,
			response:        trustchainResponse(chainEntry{chain.selfSignedLeaf, true}),
			wantCertificate: chain.selfSignedLeaf,
		},
		{
			name:     "leaf alone without its issuer",
			issued:   chain.leaf,
			response: trustchainResponse(chainEntry{chain.leaf, false}),
			wantErr:  trustchain.ErrIncompleteChain,
		},
		{
			name:     "empty chain",
			issued:   chain.leaf,
			response: "[]",
			wantErr:  trustchain.ErrEmptyChain,
		},
		{
			name:     "entry that is not a certificate",
			issued:   chain.leaf,
			response: trustchainResponse(chainEntry{chain.leaf, false}, chainEntry{"-----BEGIN CERTIFICATE-----\nbm90IGEgY2VydA==\n-----END CERTIFICATE-----\n", true}),
			wantErr:  trustchain.ErrInvalidCertificate,
		},
		{
			name:     "Horizon error",
			issued:   chain.leaf,
			status:   http.StatusInternalServerError,
			response: horizonError("Internal error", http.StatusInternalServerError),
			wantErr:  trustchain.ErrFetchFailed,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			status := tc.status
			if status == 0 {
				status = http.StatusOK
			}
			issuer, _ := newIssuerForServer(t, trustchainServer(t, tc.issued, status, tc.response))
			certificateRequest := legacyCertificateRequest()

			_, err := issuer.handleCompletedRequest(completedRequest(t, issuedCertificate(tc.issued)), certificateRequest)

			ready := cmutil.GetCertificateRequestCondition(certificateRequest, cmapi.CertificateRequestConditionReady)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("handleCompletedRequest() error = %v, want %v", err, tc.wantErr)
				}
				if len(certificateRequest.Status.Certificate) != 0 || len(certificateRequest.Status.CA) != 0 {
					t.Errorf("Status.Certificate = %q, Status.CA = %q, want both empty", certificateRequest.Status.Certificate, certificateRequest.Status.CA)
				}
				if ready != nil {
					t.Errorf("Ready condition = %+v, want none so that the request is retried", ready)
				}
				return
			}

			if err != nil {
				t.Fatalf("handleCompletedRequest() error = %v", err)
			}
			if got := string(certificateRequest.Status.Certificate); got != tc.wantCertificate {
				t.Errorf("Status.Certificate = %q, want %q", got, tc.wantCertificate)
			}
			if got := string(certificateRequest.Status.CA); got != tc.wantCA {
				t.Errorf("Status.CA = %q, want %q", got, tc.wantCA)
			}
			if ready == nil || ready.Status != cmmeta.ConditionTrue || ready.Reason != cmapi.CertificateRequestReasonIssued {
				t.Errorf("Ready condition = %+v, want True/Issued", ready)
			}
		})
	}
}
