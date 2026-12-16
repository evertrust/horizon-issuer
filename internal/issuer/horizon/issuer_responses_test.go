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
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	cmutil "github.com/cert-manager/cert-manager/pkg/api/util"
	cmapi "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	cmmeta "github.com/cert-manager/cert-manager/pkg/apis/meta/v1"
	horizon "github.com/evertrust/horizon-go/v2"
	"github.com/evertrust/horizon-go/v2/models"
	"github.com/evertrust/trustcore/horizonrequest"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/evertrust/horizon-issuer/api/v1beta1"
)

// Minimal Horizon responses carrying the required properties of each variant. horizon-go
// picks the variant from the "workflow" field, so a renew workflow must not be handled as
// an enroll one (regression for the nil pointer dereference on renewal with horizon-go >= 2.10).
const (
	renewRequestId = "renew-request-id"
	testNamespace  = "default"

	renewSubmitResponse = `{"module":"webra","workflow":"renew","_id":"renew-request-id","holderId":"holder",
		"lastModificationDate":1,"profile":"issuer","registrationDate":1,"removeAt":1,"status":"pending"}`
	renewPendingResponse = `{"module":"webra","workflow":"renew","_id":"renew-request-id","holderId":"holder",
		"lastModificationDate":1,"profile":"issuer","registrationDate":1,"removeAt":1,"status":"pending"}`
	renewDeniedResponse = `{"module":"webra","workflow":"renew","_id":"renew-request-id","holderId":"holder",
		"lastModificationDate":1,"profile":"issuer","registrationDate":1,"removeAt":1,"status":"denied"}`
)

func newIssuerForServer(t *testing.T, handler http.Handler) (*HorizonIssuer, v1beta1.IssuerSpec) {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)

	config := horizon.NewConfiguration()
	config.Servers = horizon.ServerConfigurations{{URL: server.URL}}
	config.Scheme = ""
	return &HorizonIssuer{Client: *horizon.NewAPIClient(config)}, v1beta1.IssuerSpec{URL: server.URL, Profile: "issuer"}
}

func certificateRequestForRenew() *cmapi.CertificateRequest {
	return &cmapi.CertificateRequest{
		ObjectMeta: metav1.ObjectMeta{
			Name:        "to-renew",
			Namespace:   testNamespace,
			Annotations: map[string]string{RequestIdAnnotation: renewRequestId},
		},
		Spec: cmapi.CertificateRequestSpec{Request: []byte("dummy-csr")},
	}
}

func TestSubmitRenewRequestStoresRequestId(t *testing.T) {
	issuer, spec := newIssuerForServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/requests/submit" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(renewSubmitResponse))
	}))

	certificateRequest := certificateRequestForRenew()
	delete(certificateRequest.Annotations, RequestIdAnnotation)

	if _, err := issuer.SubmitRenewRequest(context.Background(), spec, certificateRequest, "last-certificate-id"); err != nil {
		t.Fatalf("SubmitRenewRequest() error = %v", err)
	}
	if got := certificateRequest.Annotations[RequestIdAnnotation]; got != renewRequestId {
		t.Errorf("request-id annotation = %q, want %q", got, renewRequestId)
	}
	if got := certificateRequest.Annotations[RequestStatusAnnotation]; got != string(models.REQUESTSTATUS_PENDING) {
		t.Errorf("request-status annotation = %q, want %q", got, models.REQUESTSTATUS_PENDING)
	}
	ready := cmutil.GetCertificateRequestCondition(certificateRequest, cmapi.CertificateRequestConditionReady)
	if ready == nil || ready.Status != cmmeta.ConditionFalse || ready.Reason != cmapi.CertificateRequestReasonPending {
		t.Errorf("Ready condition = %+v, want False/Pending", ready)
	}
}

func TestUpdateRequestHandlesRenewWorkflow(t *testing.T) {
	tests := []struct {
		name       string
		response   string
		wantDenied bool
		wantReq    bool
	}{
		{name: "pending renew request is requeued", response: renewPendingResponse, wantReq: true},
		{name: "denied renew request is marked failed", response: renewDeniedResponse, wantDenied: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			issuer, _ := newIssuerForServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.Path != "/api/v1/requests/"+renewRequestId {
					http.NotFound(w, r)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(tc.response))
			}))

			certificateRequest := certificateRequestForRenew()
			result, err := issuer.UpdateRequest(context.Background(), certificateRequest)
			if err != nil {
				t.Fatalf("UpdateRequest() error = %v", err)
			}
			if tc.wantReq && result.RequeueAfter == 0 {
				t.Errorf("expected the pending request to be requeued, got %+v", result)
			}
			if tc.wantDenied {
				ready := cmutil.GetCertificateRequestCondition(certificateRequest, cmapi.CertificateRequestConditionReady)
				if ready == nil || ready.Status != cmmeta.ConditionFalse || ready.Reason != cmapi.CertificateRequestReasonFailed {
					t.Errorf("expected the request to be failed, conditions = %+v", certificateRequest.Status.Conditions)
				}
				if certificateRequest.Status.FailureTime == nil {
					t.Error("expected a failure time on the denied request")
				}
				if got := certificateRequest.Annotations[RequestStatusAnnotation]; got != string(models.REQUESTSTATUS_DENIED) {
					t.Errorf("unexpected %s annotation: got %q", RequestStatusAnnotation, got)
				}
			}
		})
	}
}

// requestResponse is a request as Horizon returns it on submit and on get, with extra appended to
// its properties.
func requestResponse(module models.Module, workflow models.Workflow, status models.RequestStatus, extra string) string {
	return `{"module":"` + string(module) + `","workflow":"` + string(workflow) + `","_id":"` + legacyRequestId + `","holderId":"holder",
		"lastModificationDate":1,"profile":"issuer","registrationDate":1,"removeAt":1,"template":{},
		"status":"` + string(status) + `"` + extra + `}`
}

// The issuer only submits WebRA enroll and renew requests, so it refuses to handle any other one.
func TestSupportedRequest(t *testing.T) {
	tests := []struct {
		module   models.Module
		workflow models.Workflow
		wantErr  error
	}{
		{module: models.MODULE_WEBRA, workflow: models.WORKFLOW_ENROLL},
		{module: models.MODULE_WEBRA, workflow: models.WORKFLOW_RENEW},
		{module: models.MODULE_WEBRA, workflow: models.WORKFLOW_REVOKE, wantErr: horizonrequest.ErrUnexpectedRequest},
		{module: models.MODULE_WEBRA, workflow: models.WORKFLOW_UPDATE, wantErr: horizonrequest.ErrUnexpectedRequest},
		{module: models.MODULE_WEBRA, workflow: models.WORKFLOW_RECOVER, wantErr: horizonrequest.ErrUnexpectedRequest},
		{module: models.MODULE_EST, workflow: models.WORKFLOW_ENROLL, wantErr: horizonrequest.ErrUnexpectedRequest},
		{module: models.MODULE_SCEP, workflow: models.WORKFLOW_ENROLL, wantErr: horizonrequest.ErrUnexpectedRequest},
	}

	for _, tc := range tests {
		t.Run(string(tc.module)+" "+string(tc.workflow), func(t *testing.T) {
			body := []byte(requestResponse(tc.module, tc.workflow, models.REQUESTSTATUS_PENDING, ""))
			check := func(source string, request horizonrequest.Request, err error) {
				t.Helper()
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("%s: error = %v, want %v", source, err, tc.wantErr)
				}
				if tc.wantErr == nil && (request.ID != legacyRequestId || request.Workflow != tc.workflow) {
					t.Errorf("%s: request = %v, want the %s request %s", source, request, tc.workflow, legacyRequestId)
				}
			}

			var submitted models.RequestSubmit201Response
			if err := json.Unmarshal(body, &submitted); err != nil {
				t.Fatal(err)
			}
			request, err := supportedRequest(horizonrequest.FromSubmit(&submitted))
			check("submit", request, err)

			var fetched models.RequestGet200Response
			if err := json.Unmarshal(body, &fetched); err != nil {
				t.Fatal(err)
			}
			request, err = supportedRequest(horizonrequest.FromGet(&fetched))
			check("get", request, err)
		})
	}

	t.Run("no request", func(t *testing.T) {
		if _, err := supportedRequest(horizonrequest.FromSubmit(nil)); !errors.Is(err, horizonrequest.ErrNoResponse) {
			t.Errorf("submit: error = %v, want %v", err, horizonrequest.ErrNoResponse)
		}
		if _, err := supportedRequest(horizonrequest.FromGet(&models.RequestGet200Response{})); !errors.Is(err, horizonrequest.ErrNoResponse) {
			t.Errorf("get: error = %v, want %v", err, horizonrequest.ErrNoResponse)
		}
	})
}

// Enroll request as Horizon returns it once an approver has released the challenge.
const enrollApprovedWithChallengeResponse = `{"module":"webra","workflow":"enroll","_id":"enroll-request-id",
	"lastModificationDate":1,"profile":"issuer","registrationDate":1,"removeAt":1,"status":"approved",
	"template":{},"password":{"value":"challenge"}}`

func enrollResponseWithStatus(status string, extra string) string {
	return `{"module":"webra","workflow":"enroll","_id":"enroll-request-id","lastModificationDate":1,
		"profile":"issuer","registrationDate":1,"removeAt":1,"template":{},"status":"` + status + `"` + extra + `}`
}

func TestConsumeChallengeFollowsRequestStatus(t *testing.T) {
	tests := []struct {
		name        string
		response    string
		wantRequeue bool
		wantDenied  bool
		wantFailed  bool
	}{
		{name: "request still pending after the challenge is requeued", response: enrollResponseWithStatus("pending", ""), wantRequeue: true},
		{name: "request still processing after the challenge is requeued", response: enrollResponseWithStatus("processing", ""), wantRequeue: true},
		{name: "denied request is marked failed", response: enrollResponseWithStatus("denied", ""), wantDenied: true},
		{name: "canceled request is marked failed", response: enrollResponseWithStatus("canceled", ""), wantDenied: true},
		{name: "failed request is marked invalid", response: enrollResponseWithStatus("failed", `,"error":"boom"`), wantFailed: true},
	}

	csr := newCSR(t, x509.CertificateRequest{Subject: pkix.Name{CommonName: testDNSName}})
	csrPEM := encodeCSR(csr)

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			issuer, _ := newIssuerForServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch {
				case r.Method == http.MethodPost && r.URL.Path == challengeSubmitPath:
					_, _ = w.Write([]byte(`{"certificate":"dummy"}`))
				case r.Method == http.MethodGet && r.URL.Path == "/api/v1/requests/enroll-request-id":
					_, _ = w.Write([]byte(tc.response))
				default:
					http.NotFound(w, r)
				}
			}))

			var request models.WebRAEnrollRequestOnGetResponse
			if err := json.Unmarshal([]byte(enrollApprovedWithChallengeResponse), &request); err != nil {
				t.Fatal(err)
			}
			certificateRequest := &cmapi.CertificateRequest{
				ObjectMeta: metav1.ObjectMeta{
					Name:        "to-enroll",
					Namespace:   testNamespace,
					Annotations: map[string]string{RequestIdAnnotation: "enroll-request-id"},
				},
				Spec: cmapi.CertificateRequestSpec{Request: csrPEM},
			}

			result, err := issuer.ConsumeChallenge(context.Background(), &request, "challenge", certificateRequest)
			if tc.wantFailed {
				if err == nil || !strings.Contains(err.Error(), "boom") {
					t.Fatalf("expected the Horizon error to be reported, got %v", err)
				}
				invalid := cmutil.GetCertificateRequestCondition(certificateRequest, cmapi.CertificateRequestConditionInvalidRequest)
				if invalid == nil || invalid.Status != cmmeta.ConditionTrue {
					t.Errorf("expected the InvalidRequest condition, conditions = %+v", certificateRequest.Status.Conditions)
				}
				return
			}
			if err != nil {
				t.Fatalf("ConsumeChallenge() error = %v", err)
			}
			if tc.wantRequeue && result.RequeueAfter == 0 {
				t.Errorf("expected the request to be requeued, got %+v", result)
			}
			if tc.wantDenied {
				ready := cmutil.GetCertificateRequestCondition(certificateRequest, cmapi.CertificateRequestConditionReady)
				if ready == nil || ready.Status != cmmeta.ConditionFalse || ready.Reason != cmapi.CertificateRequestReasonFailed {
					t.Errorf("expected the request to be failed, conditions = %+v", certificateRequest.Status.Conditions)
				}
				if certificateRequest.Status.FailureTime == nil {
					t.Error("expected a failure time on the denied request")
				}
			}
		})
	}
}
