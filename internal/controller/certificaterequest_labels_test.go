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

package controller

import (
	"context"

	cmapi "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	"github.com/evertrust/trustcore/horizonlabel"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	horizonapi "github.com/evertrust/horizon-issuer/api/v1beta1"
	horizonissuer "github.com/evertrust/horizon-issuer/internal/issuer/horizon"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

// The labels sent to Horizon come from the DefaultTemplate of the issuer, the annotations of the
// Ingress and of the Certificate, then the OverrideTemplate of the issuer.
var _ = Describe("CertificateRequestReconciler labels", func() {
	const (
		namespace       = "ns-labels"
		issuerName      = "issuer-labels"
		certificateName = "cert-labels"
		ingressName     = "ingress-labels"
	)

	const (
		fromDefault     = "from-default"
		fromIngress     = "from-ingress"
		fromCertificate = "from-certificate"
		fromOverride    = "from-override"
	)

	labelAnnotation := func(key string) string { return horizonissuer.LabelAnnotation + "." + key }

	// labelsFor returns the labels certificateMetadata reads for a CertificateRequest of a
	// Certificate with certificateAnnotations, owned by an Ingress with ingressAnnotations when
	// they are not nil, and issued by an issuer with the given templates.
	labelsFor := func(defaultTemplate, overrideTemplate *horizonapi.IssuerTemplate, ingressAnnotations, certificateAnnotations map[string]string) []horizonlabel.Label {
		testScheme := buildTestScheme()
		Expect(networkingv1.AddToScheme(testScheme)).To(Succeed())

		issuer := readyIssuer(namespace, issuerName)
		issuer.Spec.DefaultTemplate = defaultTemplate
		issuer.Spec.OverrideTemplate = overrideTemplate

		certificate := &cmapi.Certificate{ObjectMeta: metav1.ObjectMeta{
			Name:        certificateName,
			Namespace:   namespace,
			Annotations: certificateAnnotations,
		}}
		objects := []client.Object{issuer, certificate}
		if ingressAnnotations != nil {
			certificate.OwnerReferences = []metav1.OwnerReference{{APIVersion: "networking.k8s.io/v1", Kind: "Ingress", Name: ingressName}}
			objects = append(objects, &networkingv1.Ingress{ObjectMeta: metav1.ObjectMeta{
				Name:        ingressName,
				Namespace:   namespace,
				Annotations: ingressAnnotations,
			}})
		}

		certificateRequest := certificateRequestForTests(namespace, "req-labels", issuerName, true)
		certificateRequest.Annotations[cmapi.CertificateNameKey] = certificateName

		fakeClient := fake.NewClientBuilder().WithScheme(testScheme).WithObjects(objects...).Build()
		reconciler := newCertificateRequestReconcilerForTests(fakeClient, testScheme, "")

		labels, _, _, _, err := reconciler.certificateMetadata(context.Background(), certificateRequest)
		Expect(err).NotTo(HaveOccurred())
		return labels
	}

	It("sends the labels sorted by key, the same way every time", func() {
		keys := []string{"a", "b", "c", "d", "e", "f", "g", "h"}
		annotations := make(map[string]string, len(keys))
		want := make([]horizonlabel.Label, 0, len(keys))
		for _, key := range keys {
			annotations[labelAnnotation(key)] = "value-" + key
			want = append(want, horizonlabel.Label{Key: key, Value: "value-" + key})
		}

		// Go iterates a map in a random order: read the same Certificate several times.
		for range 20 {
			Expect(labelsFor(nil, nil, nil, annotations)).To(Equal(want))
		}
	})

	It("gives each source priority over the previous one", func() {
		// Each label is named after the last source that sets it.
		const (
			lastDefault     = "last-default"
			lastIngress     = "last-ingress"
			lastCertificate = "last-certificate"
			lastOverride    = "last-override"
		)
		defaultTemplate := &horizonapi.IssuerTemplate{Labels: map[string]string{
			lastDefault: fromDefault, lastIngress: fromDefault, lastCertificate: fromDefault, lastOverride: fromDefault,
		}}
		ingressAnnotations := map[string]string{
			labelAnnotation(lastIngress): fromIngress, labelAnnotation(lastCertificate): fromIngress, labelAnnotation(lastOverride): fromIngress,
		}
		certificateAnnotations := map[string]string{
			labelAnnotation(lastCertificate): fromCertificate, labelAnnotation(lastOverride): fromCertificate,
			"other.example.com/labels.ignored": "not a horizon label",
		}
		overrideTemplate := &horizonapi.IssuerTemplate{Labels: map[string]string{lastOverride: fromOverride}}

		Expect(labelsFor(defaultTemplate, overrideTemplate, ingressAnnotations, certificateAnnotations)).To(Equal([]horizonlabel.Label{
			{Key: lastCertificate, Value: fromCertificate},
			{Key: lastDefault, Value: fromDefault},
			{Key: lastIngress, Value: fromIngress},
			{Key: lastOverride, Value: fromOverride},
		}))
	})

	It("skips a label with an empty value, keeping the value of an earlier source", func() {
		defaultTemplate := &horizonapi.IssuerTemplate{Labels: map[string]string{"environment": "staging", "team": ""}}
		certificateAnnotations := map[string]string{
			labelAnnotation("environment"): "",
			labelAnnotation("application"): "",
			labelAnnotation("owner"):       "rocket",
		}
		overrideTemplate := &horizonapi.IssuerTemplate{Labels: map[string]string{"owner": ""}}

		Expect(labelsFor(defaultTemplate, overrideTemplate, nil, certificateAnnotations)).To(Equal([]horizonlabel.Label{
			{Key: "environment", Value: "staging"},
			{Key: "owner", Value: "rocket"},
		}))
	})

	It("sends no label when no source sets one", func() {
		Expect(labelsFor(nil, nil, nil, nil)).To(BeEmpty())
	})
})
