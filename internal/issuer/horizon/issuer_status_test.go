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
	"testing"

	cmutil "github.com/cert-manager/cert-manager/pkg/api/util"
	cmapi "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	cmmeta "github.com/cert-manager/cert-manager/pkg/apis/meta/v1"
	"github.com/evertrust/horizon-go/v2/models"
	"github.com/evertrust/trustcore/horizonrequest"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// Each status Horizon can return, except completed which needs a trust chain and is covered by
// the trust chain tests. The pending statuses are those of horizonworkflow.IsPending, approved
// included. A canceled request fails the CertificateRequest like a denied one.
func TestHandleRequestStatus(t *testing.T) {
	tests := []struct {
		status      models.RequestStatus
		wantRequeue bool
		wantFailed  bool
		wantInvalid bool
		wantErr     bool
	}{
		{status: models.REQUESTSTATUS_PENDING, wantRequeue: true},
		{status: models.REQUESTSTATUS_APPROVED, wantRequeue: true},
		{status: models.REQUESTSTATUS_PROCESSING, wantRequeue: true},
		{status: models.REQUESTSTATUS_IN_PROGRESS, wantRequeue: true},
		{status: models.REQUESTSTATUS_DENIED, wantFailed: true},
		{status: models.REQUESTSTATUS_CANCELED, wantFailed: true},
		{status: models.REQUESTSTATUS_FAILED, wantInvalid: true, wantErr: true},
		{status: "unknown", wantErr: true},
	}

	for _, tc := range tests {
		t.Run(string(tc.status), func(t *testing.T) {
			issuer := &HorizonIssuer{}
			certificateRequest := &cmapi.CertificateRequest{ObjectMeta: metav1.ObjectMeta{Annotations: map[string]string{}}}

			result, err := issuer.handleRequestStatus(horizonrequest.Request{Status: tc.status}, certificateRequest)

			if (err != nil) != tc.wantErr {
				t.Fatalf("handleRequestStatus() error = %v, want an error: %v", err, tc.wantErr)
			}
			if gotRequeue := result.RequeueAfter > 0; gotRequeue != tc.wantRequeue {
				t.Errorf("requeued = %v, want %v", gotRequeue, tc.wantRequeue)
			}
			if tc.wantErr && !tc.wantInvalid {
				return
			}
			if got := certificateRequest.Annotations[RequestStatusAnnotation]; got != string(tc.status) {
				t.Errorf("%s annotation = %q, want %q", RequestStatusAnnotation, got, tc.status)
			}
			failed := cmutil.CertificateRequestHasCondition(certificateRequest, cmapi.CertificateRequestCondition{
				Type:   cmapi.CertificateRequestConditionReady,
				Status: cmmeta.ConditionFalse,
				Reason: cmapi.CertificateRequestReasonFailed,
			})
			if failed != tc.wantFailed {
				t.Errorf("Ready=False/Failed condition set = %v, want %v", failed, tc.wantFailed)
			}
			invalid := cmutil.CertificateRequestHasCondition(certificateRequest, cmapi.CertificateRequestCondition{
				Type:   cmapi.CertificateRequestConditionInvalidRequest,
				Status: cmmeta.ConditionTrue,
			})
			if invalid != tc.wantInvalid {
				t.Errorf("InvalidRequest condition set = %v, want %v", invalid, tc.wantInvalid)
			}
		})
	}
}
