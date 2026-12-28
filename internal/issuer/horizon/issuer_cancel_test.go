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
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	cmapi "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	"github.com/evertrust/horizon-go/v2/models"
	"github.com/evertrust/trustcore/horizonworkflow"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// An approver on the cluster denied a request that was already submitted: the issuer has to
// cancel it on Horizon, but only while Horizon is still waiting on it.
func TestCancelRequest(t *testing.T) {
	tests := []struct {
		name         string
		requestId    string
		response     string
		wantCancel   bool
		wantWorkflow string
		wantStatus   string
	}{
		{name: "pending enroll request is canceled", requestId: legacyRequestId, response: enrollPendingResponse, wantCancel: true, wantWorkflow: "enroll", wantStatus: "canceled"},
		{name: "pending renew request is canceled with its own workflow", requestId: renewRequestId, response: renewPendingResponse, wantCancel: true, wantWorkflow: "renew", wantStatus: "canceled"},
		{name: "request Horizon already denied is left alone", requestId: legacyRequestId, response: enrollDeniedResponse},
		{name: "request never submitted is left alone"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var cancelBody map[string]string
			gets := 0
			issuer, _ := newIssuerForServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch {
				case r.Method == http.MethodGet && r.URL.Path == "/api/v1/requests/"+tc.requestId:
					gets++
					_, _ = w.Write([]byte(tc.response))
				case r.Method == http.MethodPost && r.URL.Path == "/api/v1/requests/cancel":
					body, _ := io.ReadAll(r.Body)
					_ = json.Unmarshal(body, &cancelBody)
					// Horizon answers with the request itself, now canceled.
					_, _ = w.Write([]byte(strings.Replace(tc.response, `"status":"pending"`, `"status":"canceled"`, 1)))
				default:
					http.NotFound(w, r)
				}
			}))

			certificateRequest := &cmapi.CertificateRequest{ObjectMeta: metav1.ObjectMeta{Annotations: map[string]string{}}}
			if tc.requestId != "" {
				certificateRequest.Annotations[RequestIdAnnotation] = tc.requestId
			}

			if err := issuer.CancelRequest(context.Background(), certificateRequest); err != nil {
				t.Fatalf("CancelRequest() error = %v", err)
			}

			if tc.requestId == "" && gets != 0 {
				t.Errorf("Horizon was asked about a request that was never submitted")
			}
			if !tc.wantCancel {
				if cancelBody != nil {
					t.Errorf("cancel was sent to Horizon, body = %v", cancelBody)
				}
				if _, ok := certificateRequest.Annotations[RequestStatusAnnotation]; ok {
					t.Errorf("request-status annotation was written although nothing was canceled")
				}
				return
			}
			if cancelBody == nil {
				t.Fatal("expected a cancel to be sent to Horizon")
			}
			if cancelBody["_id"] != tc.requestId || cancelBody["module"] != "webra" || cancelBody["workflow"] != tc.wantWorkflow {
				t.Errorf("cancel body = %v, want id %q, module webra, workflow %q", cancelBody, tc.requestId, tc.wantWorkflow)
			}
			if got := certificateRequest.Annotations[RequestStatusAnnotation]; got != tc.wantStatus {
				t.Errorf("%s annotation = %q, want %q", RequestStatusAnnotation, got, tc.wantStatus)
			}
		})
	}
}

func TestCancelRequestReportsHorizonErrors(t *testing.T) {
	issuer, _ := newIssuerForServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte(enrollPendingResponse))
			return
		}
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":"SEC-PERM-001","title":"Insufficient privileges","status":403}`))
	}))

	certificateRequest := legacyCertificateRequest()
	err := issuer.CancelRequest(context.Background(), certificateRequest)
	if err == nil {
		t.Fatal("expected an error when Horizon refuses the cancel")
	}
	if got := certificateRequest.Annotations[RequestStatusAnnotation]; got == string(models.REQUESTSTATUS_CANCELED) {
		t.Errorf("request-status must not say canceled when Horizon refused the cancel")
	}
	if !errors.Is(err, horizonworkflow.ErrCancelFailed) {
		t.Errorf("CancelRequest() error = %v, want it to wrap %v", err, horizonworkflow.ErrCancelFailed)
	}
	// The message names the Horizon problem, not the HTTP status horizon-go writes.
	if !strings.Contains(err.Error(), "SEC-PERM-001 - Insufficient privileges") || strings.Contains(err.Error(), "403 Forbidden") {
		t.Errorf("CancelRequest() error = %q, want it to name the Horizon problem", err)
	}
}

// A request Horizon cannot return is reported, and nothing is canceled.
func TestCancelRequestReportsUnknownRequests(t *testing.T) {
	cancels := 0
	issuer, _ := newIssuerForServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPost {
			cancels++
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error":"REQ-001","title":"Request not found","status":404}`))
	}))

	err := issuer.CancelRequest(context.Background(), legacyCertificateRequest())
	if !errors.Is(err, horizonworkflow.ErrGetFailed) {
		t.Fatalf("CancelRequest() error = %v, want it to wrap %v", err, horizonworkflow.ErrGetFailed)
	}
	if !strings.Contains(err.Error(), "REQ-001 - Request not found") {
		t.Errorf("CancelRequest() error = %q, want it to name the Horizon problem", err)
	}
	if cancels != 0 {
		t.Errorf("cancel sent %d times, want 0", cancels)
	}
}
