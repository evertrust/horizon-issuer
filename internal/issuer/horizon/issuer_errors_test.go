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
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	cmutil "github.com/cert-manager/cert-manager/pkg/api/util"
	cmapi "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	cmmeta "github.com/cert-manager/cert-manager/pkg/apis/meta/v1"
	"github.com/evertrust/horizon-go/v2/models"
)

const (
	errCode   = "REQ-002"
	errTitle  = "Invalid Request"
	errDetail = "Label element 'environment' is mandatory | Label element 'application_name' is mandatory"
)

// consumeChallengeAnswering runs ConsumeChallenge against a Horizon that answers the challenge
// submit with the given status and body.
func consumeChallengeAnswering(t *testing.T, status int, body string) (*cmapi.CertificateRequest, error) {
	t.Helper()

	issuer, _ := newIssuerForServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPost && r.URL.Path == challengeSubmitPath {
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
			return
		}
		http.NotFound(w, r)
	}))

	response := `{"module":"webra","workflow":"enroll","_id":"enroll-request-id","lastModificationDate":1,
		"profile":"issuer","registrationDate":1,"removeAt":1,"status":"approved",
		"template":{"subject":[{"element":"CN.1","value":"example.org"}]},"password":{"value":"challenge"}}`
	var request models.WebRAEnrollRequestOnGetResponse
	if err := json.Unmarshal([]byte(response), &request); err != nil {
		t.Fatal(err)
	}
	// The template gives the identity, so the CSR is not read, and the submit fails before the
	// request is fetched again.
	certificateRequest := legacyCertificateRequest()

	_, err := issuer.ConsumeChallenge(context.Background(), &request, "challenge", certificateRequest)
	return certificateRequest, err
}

// problem is the body of a Horizon error answer.
func problem(code string, status int) string {
	return fmt.Sprintf(`{"error":%q,"title":%q,"message":%q,"status":%d,"detail":%q}`, code, errTitle, errTitle, status, errDetail)
}

// Users and alerts may match on the message of the InvalidRequest condition: it stays
// "code - title: detail".
func TestFailedRequestConditionCarriesTheHorizonProblem(t *testing.T) {
	certificateRequest, err := consumeChallengeAnswering(t, http.StatusBadRequest, problem(errCode, http.StatusBadRequest))
	if err == nil {
		t.Fatal("expected an error when Horizon refuses the request")
	}

	want := errCode + " - " + errTitle + ": " + errDetail
	condition := cmutil.GetCertificateRequestCondition(certificateRequest, cmapi.CertificateRequestConditionInvalidRequest)
	if condition == nil || condition.Status != cmmeta.ConditionTrue {
		t.Fatalf("expected an InvalidRequest condition, got %+v", certificateRequest.Status.Conditions)
	}
	if condition.Message != want {
		t.Errorf("condition message = %q, want %q", condition.Message, want)
	}
	if err.Error() != want {
		t.Errorf("error = %q, want %q", err.Error(), want)
	}
}

// A request Horizon refuses as it was made is marked invalid. A refused authentication, a
// throttled request or an unavailable Horizon is retried: the request itself is not at fault.
func TestConsumeChallengeMarksOnlyRefusedRequestsInvalid(t *testing.T) {
	tests := []struct {
		name        string
		status      int
		body        string
		wantInvalid bool
	}{
		{name: "invalid request", status: http.StatusBadRequest, body: problem(errCode, http.StatusBadRequest), wantInvalid: true},
		{name: "unknown resource", status: http.StatusNotFound, body: problem("REQ-001", http.StatusNotFound), wantInvalid: true},
		{name: "conflict", status: http.StatusConflict, body: problem("REQ-003", http.StatusConflict), wantInvalid: true},
		{name: "unauthenticated", status: http.StatusUnauthorized, body: problem("SEC-AUTH-002", http.StatusUnauthorized)},
		{name: "forbidden", status: http.StatusForbidden, body: problem("SEC-PERM-001", http.StatusForbidden)},
		{name: "permission denied answered as a bad request", status: http.StatusBadRequest, body: problem("SEC-PERM-001", http.StatusBadRequest)},
		{name: "too many requests", status: http.StatusTooManyRequests, body: `{}`},
		{name: "unavailable", status: http.StatusServiceUnavailable, body: ``},
		{name: "server error", status: http.StatusInternalServerError, body: problem("GEN-001", http.StatusInternalServerError)},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			certificateRequest, err := consumeChallengeAnswering(t, tc.status, tc.body)
			if err == nil {
				t.Fatal("expected an error when the challenge submit fails")
			}
			invalid := cmutil.CertificateRequestHasCondition(certificateRequest, cmapi.CertificateRequestCondition{
				Type:   cmapi.CertificateRequestConditionInvalidRequest,
				Status: cmmeta.ConditionTrue,
			})
			if invalid != tc.wantInvalid {
				t.Errorf("InvalidRequest condition set = %v, want %v (error %q)", invalid, tc.wantInvalid, err)
			}
			if !tc.wantInvalid && !strings.HasPrefix(err.Error(), "unable to consume challenge: ") {
				t.Errorf("error = %q, want the context of the retried failure", err)
			}
		})
	}
}
