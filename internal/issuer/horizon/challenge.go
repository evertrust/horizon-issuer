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
	"fmt"
	"net/http"

	cmapi "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	"github.com/cert-manager/cert-manager/pkg/util/pki"
	"github.com/evertrust/horizon-go/v2"
	"github.com/evertrust/horizon-go/v2/models"
	"github.com/evertrust/trustcore/horizonidentity"
	ctrl "sigs.k8s.io/controller-runtime"
)

func challengeFromRequest(request *models.WebRAEnrollRequestOnGetResponse) (string, bool) {
	if request == nil || request.GetWorkflow() != string(models.WORKFLOW_ENROLL) || request.Status != models.REQUESTSTATUS_APPROVED {
		return "", false
	}
	password := request.Password.Get()
	if password == nil {
		return "", false
	}
	challenge := password.Value.Get()
	if challenge == nil || *challenge == "" {
		return "", false
	}
	return *challenge, true
}

func (r *HorizonIssuer) ConsumeChallenge(ctx context.Context, request *models.WebRAEnrollRequestOnGetResponse, challenge string, certificateRequest *cmapi.CertificateRequest) (result ctrl.Result, err error) {
	logger := ctrl.LoggerFrom(ctx)

	logger.Info(fmt.Sprintf("Consuming challenge of request %s on profile %s", certificateRequest.UID, request.GetProfile()))

	template := models.NewWebRAChallengeSubmitRequestTemplate()
	template.SetCsr(string(certificateRequest.Spec.Request))

	if !requestDefinesIdentity(request) {
		csr, err := pki.DecodeX509CertificateRequestBytes(certificateRequest.Spec.Request)
		if err != nil {
			return r.handleFailedRequest(certificateRequest, err)
		}
		subject, sans := horizonidentity.FromCSR(csr)
		if len(subject) > 0 {
			template.SetSubject(subject)
		}
		if len(sans) > 0 {
			template.SetSans(sans)
		}
	}

	_, _, err = r.Client.ChallengeAPI.ChallengeSubmit(ctx).
		WebRAChallengeSubmitRequest(*models.NewWebRAChallengeSubmitRequest(challenge, request.GetProfile(), *template)).
		Execute()
	if err != nil {
		var apiErr *horizon.GenericOpenAPIError
		if errors.As(err, &apiErr) && apiErr.StatusCode() >= http.StatusBadRequest && apiErr.StatusCode() < http.StatusInternalServerError {
			return r.handleFailedRequest(certificateRequest, err)
		}
		return ctrl.Result{}, fmt.Errorf("unable to consume challenge: %s", formatAPIError(err))
	}

	completed, _, err := r.Client.RequestAPI.RequestGet(ctx, request.Id).Execute()
	if err != nil {
		return ctrl.Result{}, fmt.Errorf("%w: %v", errors.New("unable to fetch request from Horizon"), err)
	}
	fetched, err := requestFromGetResponse(completed)
	if err != nil {
		return ctrl.Result{}, err
	}

	return r.handleRequestStatus(fetched, certificateRequest)
}

func requestDefinesIdentity(request *models.WebRAEnrollRequestOnGetResponse) bool {
	return len(request.Template.GetSubject()) > 0 ||
		len(request.Template.GetSans()) > 0 ||
		len(request.Template.GetExtensions()) > 0
}
