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
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/url"
	"reflect"
	"testing"

	cmapi "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	"github.com/evertrust/horizon-go/v2/models"
	"github.com/evertrust/horizon-go/v2/utils"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const (
	testDNSName         = "example.org"
	testOrganization    = "EverTrust"
	testUnitRD          = "R&D"
	testUnitIntegration = "Integration"
)

func newCSR(t *testing.T, template x509.CertificateRequest) *x509.CertificateRequest {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &template, key)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		t.Fatal(err)
	}
	return csr
}

func TestChallengeFromRequest(t *testing.T) {
	secret := func(value string) models.NullableSecretString {
		return *models.NewNullableSecretString(&models.SecretString{Value: *utils.NewNullableString(&value)})
	}

	tests := []struct {
		name          string
		request       models.WebRAEnrollRequestOnGetResponse
		wantChallenge string
		wantOk        bool
	}{
		{
			name: "approved enroll request holding a challenge",
			request: models.WebRAEnrollRequestOnGetResponse{
				Workflow: string(models.WORKFLOW_ENROLL),
				Status:   models.REQUESTSTATUS_APPROVED,
				Password: secret("challenge"),
			},
			wantChallenge: "challenge",
			wantOk:        true,
		},
		{
			name: "approved enroll request without challenge",
			request: models.WebRAEnrollRequestOnGetResponse{
				Workflow: string(models.WORKFLOW_ENROLL),
				Status:   models.REQUESTSTATUS_APPROVED,
			},
		},
		{
			name: "approved enroll request with an empty challenge",
			request: models.WebRAEnrollRequestOnGetResponse{
				Workflow: string(models.WORKFLOW_ENROLL),
				Status:   models.REQUESTSTATUS_APPROVED,
				Password: secret(""),
			},
		},
		{
			name: "pending enroll request",
			request: models.WebRAEnrollRequestOnGetResponse{
				Workflow: string(models.WORKFLOW_ENROLL),
				Status:   models.REQUESTSTATUS_PENDING,
				Password: secret("challenge"),
			},
		},
		{
			name: "approved renew request",
			request: models.WebRAEnrollRequestOnGetResponse{
				Workflow: string(models.WORKFLOW_RENEW),
				Status:   models.REQUESTSTATUS_APPROVED,
				Password: secret("challenge"),
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			challenge, ok := challengeFromRequest(&tt.request)
			if challenge != tt.wantChallenge || ok != tt.wantOk {
				t.Errorf("challengeFromRequest() = (%q, %v), want (%q, %v)", challenge, ok, tt.wantChallenge, tt.wantOk)
			}
		})
	}
}

// submittedIdentity is the identity part of the template sent on challenge consumption.
type submittedIdentity struct {
	Subject []string
	Sans    []string
}

// identityOf reads the subject and SANs of a challenge submit body, as "element=value"
// and "TYPE=value1,value2", in the order they were sent.
func identityOf(t *testing.T, body []byte) submittedIdentity {
	t.Helper()

	var payload struct {
		Template struct {
			Subject []struct {
				Element string `json:"element"`
				Value   string `json:"value"`
			} `json:"subject"`
			Sans []struct {
				Type  string   `json:"type"`
				Value []string `json:"value"`
			} `json:"sans"`
		} `json:"template"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		t.Fatalf("unable to read the challenge submit body %s: %v", body, err)
	}

	var identity submittedIdentity
	for _, element := range payload.Template.Subject {
		identity.Subject = append(identity.Subject, element.Element+"="+element.Value)
	}
	for _, san := range payload.Template.Sans {
		value := san.Type + "="
		for i, v := range san.Value {
			if i > 0 {
				value += ","
			}
			value += v
		}
		identity.Sans = append(identity.Sans, value)
	}
	return identity
}

func TestConsumeChallengeSendsIdentityFromCSR(t *testing.T) {
	oid := func(parts ...int) asn1.ObjectIdentifier { return asn1.ObjectIdentifier(parts) }
	rawSubject, err := asn1.Marshal(pkix.RDNSequence{
		{{Type: oid(2, 5, 4, 3), Value: "first"}},
		{{Type: oid(2, 5, 4, 11), Value: testUnitRD}},
		{{Type: oid(2, 5, 4, 10), Value: testOrganization}},
		{{Type: oid(2, 5, 4, 11), Value: testUnitIntegration}},
		{{Type: oid(2, 5, 4, 3), Value: "second"}},
		{{Type: oid(2, 5, 4, 6), Value: "FR"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	uri, err := url.Parse("spiffe://cluster.local/ns/default/sa/example")
	if err != nil {
		t.Fatal(err)
	}
	withIdentity := newCSR(t, x509.CertificateRequest{
		RawSubject:     rawSubject,
		DNSNames:       []string{testDNSName, "www.example.org"},
		EmailAddresses: []string{"team@example.org"},
		IPAddresses:    []net.IP{net.ParseIP("10.0.0.1")},
		URIs:           []*url.URL{uri},
	})
	withoutIdentity := newCSR(t, x509.CertificateRequest{})

	tests := []struct {
		name     string
		template string
		csr      *x509.CertificateRequest
		want     submittedIdentity
	}{
		{
			name:     "template without identity sends the subject in RDN order and the SANs by type",
			template: `{}`,
			csr:      withIdentity,
			want: submittedIdentity{
				Subject: []string{"cn.1=first", "ou.1=" + testUnitRD, "o.1=" + testOrganization, "ou.2=" + testUnitIntegration, "cn.2=second", "c.1=FR"},
				Sans: []string{
					"DNSNAME=" + testDNSName + ",www.example.org",
					"RFC822NAME=team@example.org",
					"IPADDRESS=10.0.0.1",
					"URI=spiffe://cluster.local/ns/default/sa/example",
				},
			},
		},
		{
			name:     "template defining the subject sends no subject and no SANs",
			template: `{"subject":[{"element":"cn.1","value":"from-template"}]}`,
			csr:      withIdentity,
		},
		{
			name:     "template defining the SANs sends no subject and no SANs",
			template: `{"sans":[{"type":"DNSNAME","value":["from-template.example.org"]}]}`,
			csr:      withIdentity,
		},
		{
			name:     "CSR without subject and SANs sends no subject and no SANs",
			template: `{}`,
			csr:      withoutIdentity,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var submitted []byte
			issuer, _ := newIssuerForServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch {
				case r.Method == http.MethodPost && r.URL.Path == "/api/v1/challenge/submit":
					body, err := io.ReadAll(r.Body)
					if err != nil {
						t.Errorf("unable to read the challenge submit body: %v", err)
					}
					submitted = body
					_, _ = w.Write([]byte(`{"certificate":"dummy"}`))
				case r.Method == http.MethodGet && r.URL.Path == "/api/v1/requests/enroll-request-id":
					_, _ = w.Write([]byte(enrollResponseWithStatus("pending", "")))
				default:
					http.NotFound(w, r)
				}
			}))

			response := `{"module":"webra","workflow":"enroll","_id":"enroll-request-id","lastModificationDate":1,
				"profile":"issuer","registrationDate":1,"removeAt":1,"status":"approved",
				"template":` + tc.template + `,"password":{"value":"challenge"}}`
			var request models.WebRAEnrollRequestOnGetResponse
			if err := json.Unmarshal([]byte(response), &request); err != nil {
				t.Fatal(err)
			}
			certificateRequest := &cmapi.CertificateRequest{
				ObjectMeta: metav1.ObjectMeta{
					Name:        "to-enroll",
					Namespace:   testNamespace,
					Annotations: map[string]string{RequestIdAnnotation: "enroll-request-id"},
				},
				Spec: cmapi.CertificateRequestSpec{
					Request: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: tc.csr.Raw}),
				},
			}

			if _, err := issuer.ConsumeChallenge(context.Background(), &request, "challenge", certificateRequest); err != nil {
				t.Fatalf("ConsumeChallenge() error = %v", err)
			}
			if submitted == nil {
				t.Fatal("the challenge was not submitted")
			}
			if got := identityOf(t, submitted); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("submitted identity = %+v, want %+v", got, tc.want)
			}
		})
	}
}
