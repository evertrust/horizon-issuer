/*
Copyright 2020 The cert-manager Authors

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

package controller

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"reflect"
	"strconv"
	"strings"
	"time"

	cmutil "github.com/cert-manager/cert-manager/pkg/api/util"
	cmapi "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	cmmeta "github.com/cert-manager/cert-manager/pkg/apis/meta/v1"
	"github.com/cert-manager/cert-manager/pkg/util/pki"
	"github.com/evertrust/trustcore/horizonlabel"
	corev1 "k8s.io/api/core/v1"
	v1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	utilerrors "k8s.io/apimachinery/pkg/util/errors"
	"k8s.io/client-go/tools/record"
	"k8s.io/client-go/util/retry"
	"k8s.io/utils/clock"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	horizonapi "github.com/evertrust/horizon-issuer/api/v1beta1"
	horizonissuer "github.com/evertrust/horizon-issuer/internal/issuer/horizon"
	issuerutil "github.com/evertrust/horizon-issuer/internal/issuer/util"
)

var (
	errIssuerRef = errors.New("error interpreting issuerRef")
	errGetIssuer = errors.New("error getting issuer")
)

const FinalizerName = horizonissuer.IssuerNamespace + "/finalizer"

// CertificateRequestReconciler reconciles a CertificateRequest object
type CertificateRequestReconciler struct {
	client.Client
	Scheme                   *runtime.Scheme
	Recorder                 record.EventRecorder
	ClusterResourceNamespace string
	Clock                    clock.Clock
	Issuer                   horizonissuer.HorizonIssuer
}

// +kubebuilder:rbac:groups=cert-manager.io,resources=certificaterequests;certificates,verbs=get;list;update;watch
// +kubebuilder:rbac:groups=cert-manager.io,resources=certificaterequests/finalizers,verbs=update
// +kubebuilder:rbac:groups=cert-manager.io,resources=certificaterequests/status,verbs=get;patch;update
// +kubebuilder:rbac:groups=networking.k8s.io,resources=ingresses,verbs=get;list;watch
// +kubebuilder:rbac:groups=core,resources=events,verbs=create;patch

//nolint:gocyclo
func (r *CertificateRequestReconciler) Reconcile(ctx context.Context, req ctrl.Request) (result ctrl.Result, err error) {
	log := ctrl.LoggerFrom(ctx)

	// Get the CertificateRequest
	var certificateRequest cmapi.CertificateRequest
	if err := r.Get(ctx, req.NamespacedName, &certificateRequest); err != nil {
		if err := client.IgnoreNotFound(err); err != nil {
			return ctrl.Result{}, fmt.Errorf("unexpected get error: %v", err)
		}
		log.V(1).Info("Not found. Ignoring.")
		return ctrl.Result{}, nil
	}

	// Ignore CertificateRequest if issuerRef doesn't match our group
	if certificateRequest.Spec.IssuerRef.Group != horizonapi.GroupVersion.Group {
		log.V(1).Info("Foreign group. Ignoring.", "group", certificateRequest.Spec.IssuerRef.Group)
		return ctrl.Result{}, nil
	}

	// We now have a CertificateRequest that belongs to us so we are responsible
	// for updating its Ready condition.
	setReadyCondition := func(status cmmeta.ConditionStatus, reason, message string) {
		cmutil.SetCertificateRequestCondition(
			&certificateRequest,
			cmapi.CertificateRequestConditionReady,
			status,
			reason,
			message,
		)
	}

	issuer, err := r.issuerFromRequest(ctx, &certificateRequest)
	if err != nil {
		log.Error(err, "Cannot find Issuer")
		return ctrl.Result{}, fmt.Errorf("%w", err)
	}

	var secretNamespace string
	switch issuer.(type) {
	case *horizonapi.Issuer:
		secretNamespace = certificateRequest.Namespace
		log = log.WithValues("issuer", issuer.GetName())
	case *horizonapi.ClusterIssuer:
		secretNamespace = r.ClusterResourceNamespace
		log = log.WithValues("clusterissuer", issuer.GetName())
	default:
		return ctrl.Result{}, nil
	}

	issuerSpec, issuerStatus, err := issuerutil.GetSpecAndStatus(issuer)
	if err != nil {
		log.Error(err, "Unable to get the IssuerStatus. Ignoring.")
		setReadyCondition(cmmeta.ConditionFalse, cmapi.CertificateRequestReasonFailed, err.Error())
		r.Recorder.Event(&certificateRequest, corev1.EventTypeWarning, "Error", err.Error())
		return ctrl.Result{}, nil
	}

	if !issuerutil.IsReady(issuerStatus) {
		log.V(1).Info("Issuer not ready")
		return ctrl.Result{}, nil
	}

	secretName := types.NamespacedName{
		Name:      issuerSpec.AuthSecretName,
		Namespace: secretNamespace,
	}

	var secret corev1.Secret

	err = r.Get(ctx, secretName, &secret)
	if err != nil {
		return ctrl.Result{}, fmt.Errorf("%w, secret name: %s, reason: %v", errGetAuthSecret, secretName, err)
	}

	// From here, we're ready to instantiate a Horizon client
	clientFromIssuer, err := horizonissuer.ClientFromIssuer(log, issuerSpec, secret)
	if err != nil || clientFromIssuer == nil {
		return ctrl.Result{}, fmt.Errorf("%s: %v", "Unable to instantiate an Horizon client", err)
	}
	defer clientFromIssuer.CloseIdleConnections()

	r.Issuer.Client = *clientFromIssuer

	if issuerSpec.RevokeCertificates {
		// examine DeletionTimestamp to determine if object is under deletion
		if certificateRequest.DeletionTimestamp.IsZero() {
			// The object is not being deleted, so if it does not have our finalizer,
			// then lets add the finalizer and update the object. This is equivalent
			// registering our finalizer.
			if !controllerutil.ContainsFinalizer(&certificateRequest, FinalizerName) {
				controllerutil.AddFinalizer(&certificateRequest, FinalizerName)
			}
		} else {
			// The object is being deleted
			err = r.handleDeletion(ctx, &certificateRequest)
			if err != nil {
				return ctrl.Result{}, err
			}
			// Stop reconciliation as the item is being deleted
			return ctrl.Result{}, nil
		}
	}

	// Ignore CertificateRequest if it is already Ready
	if cmutil.CertificateRequestHasCondition(&certificateRequest, cmapi.CertificateRequestCondition{
		Type:   cmapi.CertificateRequestConditionReady,
		Status: cmmeta.ConditionTrue,
	}) {
		if err := r.syncLastCertificateId(ctx, &certificateRequest); err != nil {
			return ctrl.Result{}, fmt.Errorf("unable to set %s on the parent Certificate: %w", horizonissuer.LastCertificateIdAnnotation, err)
		}
		log.V(1).Info("CertificateRequest is Ready. Ignoring.")
		return ctrl.Result{}, nil
	}
	// Ignore CertificateRequest if it is already Failed
	if cmutil.CertificateRequestHasCondition(&certificateRequest, cmapi.CertificateRequestCondition{
		Type:   cmapi.CertificateRequestConditionReady,
		Status: cmmeta.ConditionFalse,
		Reason: cmapi.CertificateRequestReasonFailed,
	}) {
		log.V(1).Info("CertificateRequest is Failed. Ignoring.")
		return ctrl.Result{}, nil
	}
	// Ignore CertificateRequest if it already has a Denied Ready Reason
	if cmutil.CertificateRequestHasCondition(&certificateRequest, cmapi.CertificateRequestCondition{
		Type:   cmapi.CertificateRequestConditionReady,
		Status: cmmeta.ConditionFalse,
		Reason: cmapi.CertificateRequestReasonDenied,
	}) {
		log.V(1).Info("CertificateRequest already has a Ready condition with Denied Reason. Ignoring.")
		return ctrl.Result{}, nil
	}

	certificateRequestCopy := certificateRequest.DeepCopy()

	// Update the CSR object when returning from the Reconcile function
	defer func() {
		if err != nil {
			if !cmutil.CertificateRequestHasCondition(&certificateRequest, cmapi.CertificateRequestCondition{
				Type:   cmapi.CertificateRequestConditionInvalidRequest,
				Status: cmmeta.ConditionTrue,
				Reason: cmapi.CertificateRequestReasonFailed,
			}) {
				setReadyCondition(cmmeta.ConditionFalse, cmapi.CertificateRequestReasonPending, err.Error())
			} else {
				setReadyCondition(cmmeta.ConditionFalse, cmapi.CertificateRequestReasonFailed, "Invalid request")
			}
			certificateRequest.Status.FailureTime = &metav1.Time{Time: time.Now()}
			r.Recorder.Event(&certificateRequest, corev1.EventTypeWarning, "Error", err.Error())
		}

		metadataChanged := !reflect.DeepEqual(certificateRequestCopy.Annotations, certificateRequest.Annotations) ||
			!reflect.DeepEqual(certificateRequestCopy.Finalizers, certificateRequest.Finalizers)
		statusChanged := !reflect.DeepEqual(certificateRequestCopy.Status, certificateRequest.Status)

		var updateErr, statusUpdateErr, parentUpdateErr error
		if metadataChanged {
			updateErr = r.updateCertificateRequestMetadataWithRetry(ctx, req.NamespacedName, &certificateRequest)
		}
		if statusChanged {
			statusUpdateErr = r.updateCertificateRequestStatusWithRetry(ctx, req.NamespacedName, &certificateRequest)
		}

		// Once Horizon returned a certificate ID, copy it to the parent Certificate for the next renewal.
		// If this fails after the request was saved as Ready, the Ready branch above retries it.
		parentUpdateErr = r.syncLastCertificateId(ctx, &certificateRequest)

		if updateErr != nil || statusUpdateErr != nil || parentUpdateErr != nil {
			err = utilerrors.NewAggregate([]error{err, updateErr, statusUpdateErr, parentUpdateErr})
			result = ctrl.Result{}
		}
	}()

	// An approver on the cluster denied the request: mark it Ready=False/Denied with a failure
	// time. If it had already been submitted, the Horizon side is canceled first; when that fails
	// the reconcile returns an error so that the cancel is retried before the request is closed.
	if cmutil.CertificateRequestIsDenied(&certificateRequest) {
		log.Info("CertificateRequest has been denied. Marking as failed.")

		if err := r.Issuer.CancelRequest(ctx, &certificateRequest); err != nil {
			return ctrl.Result{}, err
		}

		if certificateRequest.Status.FailureTime == nil {
			nowTime := metav1.NewTime(r.Clock.Now())
			certificateRequest.Status.FailureTime = &nowTime
		}

		message := "The CertificateRequest was denied by an approval controller"
		setReadyCondition(cmmeta.ConditionFalse, cmapi.CertificateRequestReasonDenied, message)
		return ctrl.Result{}, nil
	}

	if issuerSpec.DnsChecker != nil {
		// parse the certificate request and get all SANs
		csr, err := pki.DecodeX509CertificateRequestBytes(certificateRequest.Spec.Request)
		if err != nil {
			return ctrl.Result{}, fmt.Errorf("%w", err)
		}

		toCheck := append([]string{csr.Subject.CommonName}, csr.DNSNames...)

		// check if the SANs are valid
		resolver := &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
				d := net.Dialer{
					Timeout: time.Millisecond * time.Duration(10000),
				}
				return d.DialContext(ctx, network, issuerSpec.DnsChecker.Server)
			},
		}
		for _, dnsName := range toCheck {
			log.Info("Checking DNS name", "dnsName", dnsName)
			_, err := resolver.LookupHost(context.Background(), dnsName)
			if err != nil {
				return ctrl.Result{}, fmt.Errorf("certificate failed the DNS validation: could not resolve %s on %s", dnsName, issuerSpec.DnsChecker.Server)
			}
		}
	}

	if _, ok := certificateRequest.Annotations[horizonissuer.RequestIdAnnotation]; ok {
		return r.Issuer.UpdateRequest(ctx, &certificateRequest)
	}

	certificate, err := issuerutil.CertificateFromRequest(r.Client, ctx, &certificateRequest)
	if err != nil {
		return ctrl.Result{}, fmt.Errorf("%w", err)
	}
	parentIssuingReason := cmutil.GetCertificateCondition(certificate, cmapi.CertificateConditionIssuing).Reason
	// If the parent certificate already has a CertificateIdAnnotation, we should submit a renew request
	shouldRenew := metav1.HasAnnotation(certificate.ObjectMeta, horizonissuer.LastCertificateIdAnnotation) &&
		(parentIssuingReason == "ManuallyTriggered" || parentIssuingReason == "Renewing" || parentIssuingReason == "Expired")

	if shouldRenew {
		return r.Issuer.SubmitRenewRequest(ctx, *issuerSpec, &certificateRequest, certificate.Annotations[horizonissuer.LastCertificateIdAnnotation])
	}

	// Else, we consider this a new certificate and submit an enroll request
	labels, owner, team, contactEmail, err := r.certificateMetadata(ctx, &certificateRequest)
	if err != nil {
		return ctrl.Result{}, fmt.Errorf("%w", err)
	}
	return r.Issuer.SubmitEnrollRequest(ctx, *issuerSpec, labels, owner, team, contactEmail, &certificateRequest)
}

func (r *CertificateRequestReconciler) handleDeletion(ctx context.Context, certificateRequest *cmapi.CertificateRequest) error {
	if controllerutil.ContainsFinalizer(certificateRequest, FinalizerName) {
		// our finalizer is present, so lets handle any external dependency. A certificate that
		// Horizon already holds as revoked needs nothing more, so the finalizer can go.
		alreadyRevoked, err := r.Issuer.RevokeCertificate(ctx, certificateRequest)
		if err != nil {
			return err
		}

		issuer, issuerErr := r.issuerFromRequest(ctx, certificateRequest)
		if issuerErr != nil {
			ctrl.LoggerFrom(ctx).Info("Unable to fetch issuer to record revocation event", "error", issuerErr)
		} else if alreadyRevoked {
			r.Recorder.Event(issuer, corev1.EventTypeNormal, "CertificateAlreadyRevoked", fmt.Sprintf("Certificate of request %s was already revoked on Horizon", certificateRequest.Name))
		} else {
			r.Recorder.Event(issuer, corev1.EventTypeNormal, "RevokedCertificate", fmt.Sprintf("Revoked certificate request %s on Horizon", certificateRequest.Name))
		}

		// remove our finalizer from the list and update it.
		controllerutil.RemoveFinalizer(certificateRequest, FinalizerName)
		if err := r.Update(ctx, certificateRequest); err != nil {
			return err
		}
	}

	return nil
}

func (r *CertificateRequestReconciler) updateCertificateRequestMetadataWithRetry(ctx context.Context, name types.NamespacedName, desired *cmapi.CertificateRequest) error {
	return retry.RetryOnConflict(retry.DefaultRetry, func() error {
		var latest cmapi.CertificateRequest
		if err := r.Get(ctx, name, &latest); err != nil {
			return err
		}

		latest.Annotations = mergeStringMap(latest.Annotations, desired.Annotations)
		applyManagedFinalizer(&latest, desired)

		return r.Update(ctx, &latest)
	})
}

func (r *CertificateRequestReconciler) updateCertificateRequestStatusWithRetry(ctx context.Context, name types.NamespacedName, desired *cmapi.CertificateRequest) error {
	return retry.RetryOnConflict(retry.DefaultRetry, func() error {
		var latest cmapi.CertificateRequest
		if err := r.Get(ctx, name, &latest); err != nil {
			return err
		}

		copyManagedStatusFields(&latest, desired)
		return r.Status().Update(ctx, &latest)
	})
}

// syncLastCertificateId copies the Horizon certificate ID of an issued request onto its parent
// Certificate, where the next request reads it to choose a renewal over an enrollment.
func (r *CertificateRequestReconciler) syncLastCertificateId(ctx context.Context, certificateRequest *cmapi.CertificateRequest) error {
	certificateId := certificateRequest.Annotations[horizonissuer.CertificateIdAnnotation]
	certificateName := certificateRequest.Annotations[cmapi.CertificateNameKey]
	if certificateId == "" || certificateName == "" {
		return nil
	}

	log := ctrl.LoggerFrom(ctx)
	name := types.NamespacedName{Namespace: certificateRequest.Namespace, Name: certificateName}

	return retry.RetryOnConflict(retry.DefaultRetry, func() error {
		var certificate cmapi.Certificate
		if err := r.Get(ctx, name, &certificate); err != nil {
			if apierrors.IsNotFound(err) {
				log.V(1).Info("Parent Certificate not found, not recording the certificate ID", "certificate", name)
				return nil
			}
			return err
		}

		if certificate.Annotations[horizonissuer.LastCertificateIdAnnotation] == certificateId {
			return nil
		}
		if requestPredatesCertificateRevision(certificateRequest, &certificate) {
			log.V(1).Info("CertificateRequest is older than the parent Certificate revision, not recording its certificate ID", "certificate", name)
			return nil
		}

		if certificate.Annotations == nil {
			certificate.Annotations = make(map[string]string)
		}
		certificate.Annotations[horizonissuer.LastCertificateIdAnnotation] = certificateId
		return r.Update(ctx, &certificate)
	})
}

// requestPredatesCertificateRevision tells whether cert-manager has already issued a later
// revision of the Certificate than the one this request was created for. When either revision is
// unknown, the request is treated as current.
func requestPredatesCertificateRevision(certificateRequest *cmapi.CertificateRequest, certificate *cmapi.Certificate) bool {
	if certificate.Status.Revision == nil {
		return false
	}
	requestRevision, err := strconv.Atoi(certificateRequest.Annotations[cmapi.CertificateRequestRevisionAnnotationKey])
	if err != nil {
		return false
	}
	return requestRevision < *certificate.Status.Revision
}

func mergeStringMap(dst, src map[string]string) map[string]string {
	if len(src) == 0 {
		return dst
	}
	if dst == nil {
		dst = make(map[string]string, len(src))
	}
	maps.Copy(dst, src)
	return dst
}

func applyManagedFinalizer(latest, desired *cmapi.CertificateRequest) {
	hasFinalizer := controllerutil.ContainsFinalizer(desired, FinalizerName)
	if hasFinalizer && !controllerutil.ContainsFinalizer(latest, FinalizerName) {
		controllerutil.AddFinalizer(latest, FinalizerName)
	}
	if !hasFinalizer && controllerutil.ContainsFinalizer(latest, FinalizerName) {
		controllerutil.RemoveFinalizer(latest, FinalizerName)
	}
}

// copyManagedStatusFields copies the status fields this controller owns onto the latest version of
// the object. It leaves Approved and Denied alone: the cluster's approval policies own those.
func copyManagedStatusFields(latest, desired *cmapi.CertificateRequest) {
	for _, conditionType := range []cmapi.CertificateRequestConditionType{
		cmapi.CertificateRequestConditionReady,
		cmapi.CertificateRequestConditionInvalidRequest,
	} {
		if desiredCondition := findConditionByType(desired.Status.Conditions, conditionType); desiredCondition != nil {
			cmutil.SetCertificateRequestCondition(
				latest,
				desiredCondition.Type,
				desiredCondition.Status,
				desiredCondition.Reason,
				desiredCondition.Message,
			)
		}
	}

	if desired.Status.FailureTime != nil {
		t := *desired.Status.FailureTime
		latest.Status.FailureTime = &t
	}
	if len(desired.Status.Certificate) > 0 {
		latest.Status.Certificate = append([]byte(nil), desired.Status.Certificate...)
	}
	if len(desired.Status.CA) > 0 {
		latest.Status.CA = append([]byte(nil), desired.Status.CA...)
	}
}

func findConditionByType(conditions []cmapi.CertificateRequestCondition, conditionType cmapi.CertificateRequestConditionType) *cmapi.CertificateRequestCondition {
	for i := range conditions {
		if conditions[i].Type == conditionType {
			return &conditions[i]
		}
	}
	return nil
}

// certificateMetadata returns the labels, owner, team and contact email to send to Horizon for a
// CertificateRequest. Each value comes from, in increasing priority: the DefaultTemplate of the
// issuer, the annotations of the Ingress, the annotations of the Certificate and the
// OverrideTemplate of the issuer. The labels are sorted by key (horizonlabel.FromMap), so the same
// CertificateRequest always sends the same labels in the same order. A label with an empty value
// is skipped, see setLabel.
func (r *CertificateRequestReconciler) certificateMetadata(ctx context.Context, certificateRequest *cmapi.CertificateRequest) ([]horizonlabel.Label, *string, *string, *string, error) {
	certificate, err := issuerutil.CertificateFromRequest(r.Client, ctx, certificateRequest)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	issuer, err := r.issuerFromRequest(ctx, certificateRequest)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	ingress, err := r.ingressFromCertificate(ctx, certificate)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	issuerSpec, _, err := issuerutil.GetSpecAndStatus(issuer)
	if err != nil {
		return nil, nil, nil, nil, err
	}

	var owner, team, contactEmail string
	var ownerPtr, teamPtr, contactEmailPtr *string = nil, nil, nil
	var labels = make(map[string]string)

	// Get default values from DefaultTemplate if it exists
	if issuerSpec.DefaultTemplate != nil {
		if issuerSpec.DefaultTemplate.Owner != nil {
			owner = *issuerSpec.DefaultTemplate.Owner
		}
		if issuerSpec.DefaultTemplate.Team != nil {
			team = *issuerSpec.DefaultTemplate.Team
		}
		if issuerSpec.DefaultTemplate.ContactEmail != nil {
			contactEmail = *issuerSpec.DefaultTemplate.ContactEmail
		}
		setLabels(labels, issuerSpec.DefaultTemplate.Labels)
	}

	annotations := make(map[string]string)

	// Get the annotations from the Ingress first
	if ingress != nil {
		for k, v := range ingress.GetObjectMeta().GetAnnotations() {
			annotations[k] = v
		}
	}

	if certificate != nil {
		for k, v := range certificate.GetObjectMeta().GetAnnotations() {
			annotations[k] = v
		}
	}

	for k, v := range annotations {
		switch k {
		case horizonissuer.OwnerAnnotation:
			owner = v
		case horizonissuer.TeamAnnotation:
			team = v
		case horizonissuer.ContactEmailAnnotation:
			contactEmail = v
		default:
			if key, ok := strings.CutPrefix(k, horizonissuer.LabelAnnotation+"."); ok {
				setLabel(labels, key, v)
			}
		}
	}

	if issuerSpec.OverrideTemplate != nil {
		if issuerSpec.OverrideTemplate.Owner != nil {
			owner = *issuerSpec.OverrideTemplate.Owner
		}
		if issuerSpec.OverrideTemplate.Team != nil {
			team = *issuerSpec.OverrideTemplate.Team
		}
		if issuerSpec.OverrideTemplate.ContactEmail != nil {
			contactEmail = *issuerSpec.OverrideTemplate.ContactEmail
		}
		setLabels(labels, issuerSpec.OverrideTemplate.Labels)
	}

	// Send nil instead of an empty string if the value is not set
	if owner != "" {
		ownerPtr = &owner
	}
	if team != "" {
		teamPtr = &team
	}
	if contactEmail != "" {
		contactEmailPtr = &contactEmail
	}

	return horizonlabel.FromMap(labels), ownerPtr, teamPtr, contactEmailPtr, nil
}

// setLabels copies the labels of an issuer template into labels with setLabel.
func setLabels(labels map[string]string, from map[string]string) {
	for key, value := range from {
		setLabel(labels, key, value)
	}
}

// setLabel sets a label read from an issuer template or an annotation in labels, replacing the
// value of an earlier source.
//
// A label with an empty value is skipped: an empty value means that the source does not set the
// label, so the value of an earlier source, or else the one of the Horizon template, is kept.
// trustcore refuses a label without a value (horizonlabel.ErrEmptyValue), and an annotation or a
// map entry left empty, for example by a Helm value that is not set, should not make the request
// fail. An empty key is not skipped: horizonlabel.Merge refuses it and the request fails.
func setLabel(labels map[string]string, key, value string) {
	if value != "" {
		labels[key] = value
	}
}

// issuerFromRequest returns the Issuer of a given CertificateRequest.
func (r *CertificateRequestReconciler) issuerFromRequest(ctx context.Context, certificateRequest *cmapi.CertificateRequest) (client.Object, error) {
	issuerGVK := horizonapi.GroupVersion.WithKind(certificateRequest.Spec.IssuerRef.Kind)
	issuerRO, err := r.Scheme.New(issuerGVK)
	if err != nil {
		err = fmt.Errorf("%w: %v", errIssuerRef, err)
		return nil, err
	}
	issuer := issuerRO.(client.Object)
	// Create a Namespaced name for Issuer and a non-Namespaced name for ClusterIssuer
	issuerName := types.NamespacedName{
		Name: certificateRequest.Spec.IssuerRef.Name,
	}
	switch t := issuer.(type) {
	case *horizonapi.Issuer:
		issuerName.Namespace = certificateRequest.Namespace
	case *horizonapi.ClusterIssuer:
	default:
		err := fmt.Errorf("unexpected issuer type: %v", t)
		return nil, err
	}

	// Get the Issuer or ClusterIssuer
	if err := r.Get(ctx, issuerName, issuer); err != nil {
		return nil, fmt.Errorf("%w: %v", errGetIssuer, err)
	}

	return issuer, nil
}

func (r *CertificateRequestReconciler) ingressFromCertificate(ctx context.Context, certificate *cmapi.Certificate) (*v1.Ingress, error) {
	var ingressName *types.NamespacedName
	for _, ref := range certificate.OwnerReferences {
		if ref.APIVersion == "networking.k8s.io/v1" && ref.Kind == "Ingress" {
			ingressName = &types.NamespacedName{
				Namespace: certificate.Namespace,
				Name:      ref.Name,
			}
		}
	}

	if ingressName == nil {
		return nil, nil
	}

	var ingress v1.Ingress
	err := r.Get(ctx, *ingressName, &ingress)
	return &ingress, err
}

func (r *CertificateRequestReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&cmapi.CertificateRequest{}).
		Complete(r)
}
