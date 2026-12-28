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

	cmapi "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	"github.com/cert-manager/cert-manager/pkg/util/pki"
	"github.com/evertrust/horizon-go/v2/models"
	"github.com/evertrust/trustcore/horizonerror"
	"github.com/evertrust/trustcore/horizonidentity"
	"github.com/evertrust/trustcore/horizonrequest"
	ctrl "sigs.k8s.io/controller-runtime"
)

func (r *HorizonIssuer) ConsumeChallenge(ctx context.Context, request *models.WebRAEnrollRequestOnGetResponse, challenge string, certificateRequest *cmapi.CertificateRequest) (result ctrl.Result, err error) {
	logger := ctrl.LoggerFrom(ctx)

	logger.Info(fmt.Sprintf("Consuming challenge of request %s on profile %s", certificateRequest.UID, request.GetProfile()))

	template := models.NewWebRAChallengeSubmitRequestTemplate()
	template.SetCsr(string(certificateRequest.Spec.Request))

	// The CSR gives the subject and the SANs only when the template of the request does not.
	if !horizonrequest.DefinesIdentity(request.Template.Subject, request.Template.Sans, request.Template.Extensions) {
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
		// Horizon refused the request itself: sending it again fails the same way, so the
		// CertificateRequest is marked invalid. A refused authentication is not a fault of the
		// request but of the issuer credentials or permissions, and a 408, a 429 or a network
		// error may go away: both are retried.
		switch horizonerror.Classify(err) {
		case horizonerror.InvalidRequest, horizonerror.NotFound, horizonerror.Conflict:
			return r.handleFailedRequest(certificateRequest, err)
		}
		return ctrl.Result{}, fmt.Errorf("unable to consume challenge: %s", horizonerror.Message(err))
	}

	completed, _, err := r.Client.RequestAPI.RequestGet(ctx, request.Id).Execute()
	if err != nil {
		return ctrl.Result{}, fmt.Errorf("%w: %v", errors.New("unable to fetch request from Horizon"), err)
	}
	fetched, err := supportedRequest(horizonrequest.FromGet(completed))
	if err != nil {
		return ctrl.Result{}, err
	}

	return r.handleRequestStatus(fetched, certificateRequest)
}
