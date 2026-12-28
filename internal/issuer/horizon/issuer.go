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
	"encoding/pem"
	"errors"
	"fmt"
	"time"

	cmutil "github.com/cert-manager/cert-manager/pkg/api/util"
	cmapi "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	cmmeta "github.com/cert-manager/cert-manager/pkg/apis/meta/v1"
	"github.com/evertrust/horizon-go/v2"
	"github.com/evertrust/horizon-go/v2/models"
	"github.com/evertrust/horizon-go/v2/utils"
	"github.com/evertrust/horizon-issuer/api/v1beta1"
	"github.com/evertrust/trustcore/trustchain"
	"github.com/evertrust/trustcore/x509cert"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
)

const IssuerNamespace = "horizon.evertrust.io"
const (
	RequestIdAnnotation         = IssuerNamespace + "/request-id"
	RequestStatusAnnotation     = IssuerNamespace + "/request-status"
	CertificateIdAnnotation     = IssuerNamespace + "/certificate-id"
	LastCertificateIdAnnotation = IssuerNamespace + "/last-certificate-id"
	OwnerAnnotation             = IssuerNamespace + "/owner"
	TeamAnnotation              = IssuerNamespace + "/team"
	ContactEmailAnnotation      = IssuerNamespace + "/contact-email"
	LabelAnnotation             = IssuerNamespace + "/labels"
)

const DefaultPendingRequestInterval = time.Minute / 4

type HorizonIssuer struct {
	Client horizon.APIClient

	PendingRequestInterval time.Duration
}

type horizonRequest interface {
	GetId() string
	GetStatus() models.RequestStatus
	GetWorkflow() string
	GetCertificate() models.Certificate
	GetError() string
}

func requestFromSubmitResponse(response *models.RequestSubmit201Response) (horizonRequest, error) {
	switch {
	case response.WebRAEnrollRequestOnSubmitResponse != nil:
		return response.WebRAEnrollRequestOnSubmitResponse, nil
	case response.WebRARenewRequestOnSubmitResponse != nil:
		return response.WebRARenewRequestOnSubmitResponse, nil
	default:
		return nil, errors.New("unsupported request type returned by Horizon on submit")
	}
}

func requestFromGetResponse(response *models.RequestGet200Response) (horizonRequest, error) {
	switch {
	case response.WebRAEnrollRequestOnGetResponse != nil:
		return response.WebRAEnrollRequestOnGetResponse, nil
	case response.WebRARenewRequestOnApproveResponse != nil:
		return response.WebRARenewRequestOnApproveResponse, nil
	default:
		return nil, errors.New("unsupported request type returned by Horizon on get")
	}
}

// SubmitEnrollRequest is used to initially submit a decentralized enrollement request
// to an Horizon instance, from a certificate request object. It is run only once in a CSR lifecycle,
// and sets an annotation on the CertificateRequest object to ensure it is not run again.
func (r *HorizonIssuer) SubmitEnrollRequest(ctx context.Context, issuer v1beta1.IssuerSpec, labels []models.RequestLabelElement, owner *string, team *string, contactEmail *string, certificateRequest *cmapi.CertificateRequest) (result ctrl.Result, err error) {
	logger := ctrl.LoggerFrom(ctx)

	logger.Info(fmt.Sprintf("Submitting enrollment request %s to profile %s", certificateRequest.UID, issuer.Profile))

	templateMap := make(map[string]interface{})
	templateMap["csr"] = string(certificateRequest.Spec.Request)

	template, _, err := r.Client.RequestAPI.RequestTemplate(ctx).
		RequestTemplateRequest(models.WebRAEnrollRequestOnTemplateAsRequestTemplateRequest(&models.WebRAEnrollRequestOnTemplate{
			Module:   string(models.MODULE_WEBRA),
			Workflow: string(models.WORKFLOW_ENROLL),
			Profile:  *utils.NewNullableString(&issuer.Profile),
			Template: &templateMap,
		})).
		Execute()
	if err != nil {
		return r.handleFailedRequest(certificateRequest, err)
	}

	var req models.WebRAEnrollRequestOnSubmit
	// Fill values from the template
	req.SetWorkflow(template.WebRAEnrollRequestOnTemplateResponse.GetWorkflow())
	req.SetModule(template.WebRAEnrollRequestOnTemplateResponse.GetModule())
	req.SetProfile(template.WebRAEnrollRequestOnTemplateResponse.GetProfile())
	req.Template.SetSubject(models.TemplateIndexElementsFromResponse(template.WebRAEnrollRequestOnTemplateResponse.Template.GetSubject()))
	req.Template.SetSans(models.TemplateSansFromResponse(template.WebRAEnrollRequestOnTemplateResponse.Template.GetSans()))
	req.Template.SetExtensions(models.TemplateExtensionsFromResponse(template.WebRAEnrollRequestOnTemplateResponse.Template.GetExtensions()))
	req.Template.SetLabels(models.TemplateLabelsFromResponse(template.WebRAEnrollRequestOnTemplateResponse.Template.GetLabels()))
	req.Template.SetContactEmail(models.TemplateContactEmailFromResponse(template.WebRAEnrollRequestOnTemplateResponse.Template.GetContactEmail()))
	req.Template.SetOwner(models.TemplateOwnerFromResponse(template.WebRAEnrollRequestOnTemplateResponse.Template.GetOwner()))
	req.Template.SetTeam(models.TemplateTeamFromResponse(template.WebRAEnrollRequestOnTemplateResponse.Template.GetTeam()))
	req.Template.SetMetadata(models.TemplateMetadataFromResponse(template.WebRAEnrollRequestOnTemplateResponse.Template.GetMetadata()))
	req.Template.SetCsr(string(certificateRequest.Spec.Request))
	// Override those who are set from cert-manager
	if owner != nil {
		req.Template.Owner.Get().SetValue(*owner)
	}
	if team != nil {
		req.Template.Team.Get().SetValue(*team)
	}
	if contactEmail != nil {
		req.Template.ContactEmail.Get().SetValue(*contactEmail)
	}
	// We don't merge labels with whats returned from the template
	req.Template.SetLabels(labels)

	request, _, err := r.Client.RequestAPI.RequestSubmit(ctx).
		RequestSubmitRequest(models.WebRAEnrollRequestOnSubmitAsRequestSubmitRequest(&req)).
		Execute()

	if err != nil {
		return r.handleFailedRequest(certificateRequest, err)
	}

	if certificateRequest.Annotations == nil {
		certificateRequest.Annotations = make(map[string]string)
	}

	// Update the request with the Horizon request ID
	submitted, err := requestFromSubmitResponse(request)
	if err != nil {
		return ctrl.Result{}, err
	}
	certificateRequest.Annotations[RequestIdAnnotation] = submitted.GetId()
	certificateRequest.Annotations[RequestStatusAnnotation] = string(models.REQUESTSTATUS_PENDING)

	cmutil.SetCertificateRequestCondition(
		certificateRequest,
		cmapi.CertificateRequestConditionReady,
		cmmeta.ConditionFalse,
		cmapi.CertificateRequestReasonPending,
		"Submitted enrollment request to Horizon",
	)

	return ctrl.Result{}, nil
}

func (r *HorizonIssuer) SubmitRenewRequest(ctx context.Context, issuer v1beta1.IssuerSpec, certificateRequest *cmapi.CertificateRequest, lastCertificateId string) (result ctrl.Result, err error) {
	logger := ctrl.LoggerFrom(ctx)

	logger.Info(fmt.Sprintf("Submitting renewal request %s to profile %s", certificateRequest.UID, issuer.Profile))

	csr := string(certificateRequest.Spec.Request)
	request, _, err := r.Client.RequestAPI.RequestSubmit(ctx).
		RequestSubmitRequest(models.WebRARenewRequestOnSubmitAsRequestSubmitRequest(&models.WebRARenewRequestOnSubmit{
			Module:        string(models.MODULE_WEBRA),
			Workflow:      string(models.WORKFLOW_RENEW),
			CertificateId: *utils.NewNullableString(&lastCertificateId),
			Template: &models.WebRARenewRequestTemplate{
				Csr: *utils.NewNullableString(&csr),
			},
		})).
		Execute()
	if err != nil {
		return r.handleFailedRequest(certificateRequest, err)
	}

	if certificateRequest.Annotations == nil {
		certificateRequest.Annotations = make(map[string]string)
	}

	// Update the request with the Horizon request ID
	submitted, err := requestFromSubmitResponse(request)
	if err != nil {
		return ctrl.Result{}, err
	}
	certificateRequest.Annotations[RequestIdAnnotation] = submitted.GetId()
	certificateRequest.Annotations[RequestStatusAnnotation] = string(models.REQUESTSTATUS_PENDING)

	cmutil.SetCertificateRequestCondition(
		certificateRequest,
		cmapi.CertificateRequestConditionReady,
		cmmeta.ConditionFalse,
		cmapi.CertificateRequestReasonPending,
		"Submitted renewal request to Horizon",
	)

	return ctrl.Result{}, nil
}

// UpdateRequest will fetch fresh request data from Horizon, using the horizon.evertrust.io/request-id
// annotation. It will then dispatch the action to the correct handler function.
func (r *HorizonIssuer) UpdateRequest(ctx context.Context, certificateRequest *cmapi.CertificateRequest) (result ctrl.Result, err error) {
	logger := ctrl.LoggerFrom(ctx)

	request, _, err := r.Client.RequestAPI.RequestGet(ctx, certificateRequest.Annotations[RequestIdAnnotation]).Execute()
	if err != nil {
		return ctrl.Result{}, fmt.Errorf("%w: %v", errors.New("unable to fetch request from Horizon"), err)
	}

	fetched, err := requestFromGetResponse(request)
	if err != nil {
		return ctrl.Result{}, err
	}

	logger.Info(fmt.Sprintf("Handling %s request %s", fetched.GetStatus(), certificateRequest.UID))
	if fetched.GetStatus() == models.REQUESTSTATUS_APPROVED {
		if challenge, ok := challengeFromRequest(request.WebRAEnrollRequestOnGetResponse); ok {
			return r.ConsumeChallenge(ctx, request.WebRAEnrollRequestOnGetResponse, challenge, certificateRequest)
		}
	}

	return r.handleRequestStatus(fetched, certificateRequest)
}

// handleRequestStatus dispatches a request fetched from Horizon to the handler matching
// its status. Requests that are still moving through the workflow are requeued, finished
// ones are reported on the CertificateRequest.
func (r *HorizonIssuer) handleRequestStatus(request horizonRequest, certificateRequest *cmapi.CertificateRequest) (result ctrl.Result, err error) {
	switch request.GetStatus() {
	case models.REQUESTSTATUS_COMPLETED:
		return r.handleCompletedRequest(request, certificateRequest)
	case models.REQUESTSTATUS_PENDING, models.REQUESTSTATUS_APPROVED, models.REQUESTSTATUS_PROCESSING, models.REQUESTSTATUS_IN_PROGRESS:
		setRequestStatusAnnotation(certificateRequest, string(request.GetStatus()))
		return r.handlePendingRequest()
	case models.REQUESTSTATUS_DENIED, models.REQUESTSTATUS_CANCELED:
		return r.handleDeniedRequest(certificateRequest, request.GetStatus())
	case models.REQUESTSTATUS_FAILED:
		setRequestStatusAnnotation(certificateRequest, string(models.REQUESTSTATUS_FAILED))
		msg := "request failed on Horizon"
		if reason := request.GetError(); reason != "" {
			msg = fmt.Sprintf("%s: %s", msg, reason)
		}
		return r.handleFailedRequest(certificateRequest, errors.New(msg))
	}

	return ctrl.Result{}, errors.New("invalid request status " + string(request.GetStatus()))
}

func (r *HorizonIssuer) CancelRequest(ctx context.Context, certificateRequest *cmapi.CertificateRequest) error {
	logger := ctrl.LoggerFrom(ctx)

	requestId, ok := certificateRequest.Annotations[RequestIdAnnotation]
	if !ok {
		return nil
	}

	request, _, err := r.Client.RequestAPI.RequestGet(ctx, requestId).Execute()
	if err != nil {
		return fmt.Errorf("%w: %v", errors.New("unable to fetch request from Horizon"), err)
	}
	fetched, err := requestFromGetResponse(request)
	if err != nil {
		return err
	}
	if fetched.GetStatus() != models.REQUESTSTATUS_PENDING {
		logger.Info(fmt.Sprintf("Request %s is %s on Horizon, nothing to cancel", requestId, fetched.GetStatus()))
		return nil
	}

	logger.Info(fmt.Sprintf("Canceling request %s on Horizon", requestId))
	_, _, err = r.Client.RequestAPI.RequestCancel(ctx).
		RequestCancelRequest(models.RequestCancelRequest{
			Id:       requestId,
			Module:   models.MODULE_WEBRA,
			Workflow: models.Workflow(fetched.GetWorkflow()),
		}).
		Execute()
	if err != nil {
		return fmt.Errorf("%w: %v", errors.New("unable to cancel request on Horizon"), formatAPIError(err))
	}
	setRequestStatusAnnotation(certificateRequest, string(models.REQUESTSTATUS_CANCELED))

	return nil
}

// RevokeCertificate revokes the certificate issued for the request on Horizon.
//
// Horizon refuses to revoke a certificate twice, and a certificate can be revoked before its
// request is deleted, for example by a holder policy when a newer certificate is issued. So when
// the revocation fails, the certificate is looked up on Horizon by its PEM. If Horizon holds it
// as revoked, there is nothing left to do and alreadyRevoked is true. In every other case the
// revocation error is returned so that the deletion is retried.
func (r *HorizonIssuer) RevokeCertificate(ctx context.Context, certificateRequest *cmapi.CertificateRequest) (alreadyRevoked bool, err error) {
	logger := ctrl.LoggerFrom(ctx)

	logger.Info(fmt.Sprintf("Sending revocation request for request %s", certificateRequest.UID))
	certificatePem := string(certificateRequest.Status.Certificate)
	_, _, revokeErr := r.Client.RequestAPI.RequestSubmit(ctx).
		RequestSubmitRequest(models.WebRARevokeRequestOnSubmitAsRequestSubmitRequest(&models.WebRARevokeRequestOnSubmit{
			Workflow:       string(models.WORKFLOW_REVOKE),
			CertificatePem: *utils.NewNullableString(&certificatePem),
		})).
		Execute()
	if revokeErr == nil {
		return false, nil
	}

	failure := fmt.Errorf("%w: %w", errRevokeCertificate, &apiError{inner: revokeErr, msg: formatAPIError(revokeErr)})

	revoked, lookupErr := r.certificateIsRevoked(ctx, certificateRequest.Status.Certificate)
	if lookupErr != nil {
		return false, fmt.Errorf("%w (could not check whether it is already revoked: %v)", failure, lookupErr)
	}
	if !revoked {
		return false, failure
	}

	logger.Info(fmt.Sprintf("Certificate of request %s is already revoked on Horizon", certificateRequest.UID),
		"revocationError", formatAPIError(revokeErr))
	return true, nil
}

var errRevokeCertificate = errors.New("unable to revoke certificate on Horizon")

// certificateIsRevoked looks the leaf certificate up on Horizon by its PEM and reports whether
// Horizon holds it as revoked.
func (r *HorizonIssuer) certificateIsRevoked(ctx context.Context, certificatePem []byte) (bool, error) {
	// The request holds the leaf first, followed by the rest of the chain when there is one.
	// PEMToDER rather than ParsePEM: the leaf is only sent back to Horizon, so its DER is not
	// parsed, and a certificate that crypto/x509 refuses can still be looked up.
	ders, err := x509cert.PEMToDER(certificatePem)
	if err == nil && len(ders) == 0 {
		err = x509cert.ErrNoCertificate
	}
	if err != nil {
		return false, fmt.Errorf("certificate of the request: %w", err)
	}
	leafPem := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ders[0]}))

	found, _, err := r.Client.CertificateAPI.CertificateFind(ctx).
		CertificateFindRequest(models.FindCertificateByPemAsCertificateFindRequest(models.NewFindCertificateByPem(leafPem))).
		Execute()
	if err != nil {
		return false, errors.New(formatAPIError(err))
	}
	if found == nil {
		return false, errors.New("no certificate returned by Horizon")
	}

	return found.Certificate.GetRevoked(), nil
}

func (r *HorizonIssuer) handlePendingRequest() (result ctrl.Result, err error) {
	// Horizon is still working on this request, so we come back later
	interval := r.PendingRequestInterval
	if interval <= 0 {
		interval = DefaultPendingRequestInterval
	}
	return ctrl.Result{RequeueAfter: interval}, nil
}

func (r *HorizonIssuer) handleFailedRequest(certificateRequest *cmapi.CertificateRequest, err error) (ctrl.Result, error) {
	msg := formatAPIError(err)
	cmutil.SetCertificateRequestCondition(
		certificateRequest,
		cmapi.CertificateRequestConditionInvalidRequest,
		cmmeta.ConditionTrue,
		cmapi.CertificateRequestReasonFailed,
		msg,
	)

	return ctrl.Result{}, &apiError{inner: err, msg: msg}
}

type apiError struct {
	inner error
	msg   string
}

func (e *apiError) Error() string { return e.msg }
func (e *apiError) Unwrap() error { return e.inner }

// handleDeniedRequest marks the CertificateRequest as failed when Horizon denied or canceled the
// request. cert-manager only treats two things as a failed issuance: a Denied condition, which
// belongs to approvers, and a Ready condition with the Failed reason. So this sets the latter,
// with a failure time, and the parent Certificate fails and retries with backoff as it did before.
func (r *HorizonIssuer) handleDeniedRequest(certificateRequest *cmapi.CertificateRequest, status models.RequestStatus) (result ctrl.Result, err error) {
	setRequestStatusAnnotation(certificateRequest, string(status))

	if certificateRequest.Status.FailureTime == nil {
		now := metav1.Now()
		certificateRequest.Status.FailureTime = &now
	}
	cmutil.SetCertificateRequestCondition(
		certificateRequest,
		cmapi.CertificateRequestConditionReady,
		cmmeta.ConditionFalse,
		cmapi.CertificateRequestReasonFailed,
		fmt.Sprintf("Request %s on Horizon", status),
	)

	return ctrl.Result{}, nil
}

// handleCompletedRequest stores the issued certificate on the CertificateRequest and marks it Ready.
// It does not set Approved: that is up to whatever approval policy the cluster runs.
func (r *HorizonIssuer) handleCompletedRequest(request horizonRequest, certificateRequest *cmapi.CertificateRequest) (result ctrl.Result, err error) {
	chain, err := trustchain.Fetch(context.Background(), &r.Client, []byte(request.GetCertificate().Certificate), trustchain.LeafToRoot)
	if err != nil {
		return ctrl.Result{}, fmt.Errorf("unable to build a trust chain for certificate: %w", err)
	}
	parts, err := trustchain.Split(chain)
	if err != nil {
		return ctrl.Result{}, fmt.Errorf("unable to build a trust chain for certificate: %w", err)
	}

	var certificate, ca string
	defer func() {
		if ca != "" {
			certificateRequest.Status.CA = []byte(ca)
		}
		if certificate != "" {
			if certificateRequest.Annotations == nil {
				certificateRequest.Annotations = make(map[string]string)
			}
			issued := request.GetCertificate()
			certificateRequest.Annotations[RequestStatusAnnotation] = string(models.REQUESTSTATUS_COMPLETED)
			certificateRequest.Annotations[CertificateIdAnnotation] = issued.GetId()
			certificateRequest.Annotations[OwnerAnnotation] = issued.GetOwner()
			certificateRequest.Annotations[TeamAnnotation] = issued.GetTeam()
			certificateRequest.Annotations[ContactEmailAnnotation] = issued.GetContactEmail()
			for _, label := range issued.GetLabels() {
				certificateRequest.Annotations[fmt.Sprintf("%s.%s", LabelAnnotation, label.GetKey())] = label.GetValue()
			}

			certificateRequest.Status.Certificate = []byte(certificate)
			cmutil.SetCertificateRequestCondition(
				certificateRequest,
				cmapi.CertificateRequestConditionReady,
				cmmeta.ConditionTrue,
				cmapi.CertificateRequestReasonIssued,
				"Signed",
			)
		}
	}()
	// Status.Certificate holds the leaf and the intermediates, Status.CA the root when the chain
	// has one. When the root is left out, the certificate keeps the trailing newline the issuer
	// has always written, so that its output does not change.
	certificate = trustchain.JoinPEM(append([]trustchain.Certificate{parts.Leaf}, parts.Intermediates...))
	if parts.Root != nil {
		ca = parts.Root.PEM
		certificate += "\n"
	}

	// We don't requeue this request since it is completed
	return ctrl.Result{}, nil
}

func setRequestStatusAnnotation(certificateRequest *cmapi.CertificateRequest, status string) {
	if certificateRequest.Annotations == nil {
		certificateRequest.Annotations = make(map[string]string)
	}
	certificateRequest.Annotations[RequestStatusAnnotation] = status
}
