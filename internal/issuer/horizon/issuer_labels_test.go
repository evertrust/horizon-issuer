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
	"net/http"
	"reflect"
	"strings"
	"testing"

	cmutil "github.com/cert-manager/cert-manager/pkg/api/util"
	cmapi "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	cmmeta "github.com/cert-manager/cert-manager/pkg/apis/meta/v1"
	"github.com/evertrust/trustcore/horizonlabel"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const (
	templatePath = "/api/v1/requests/template"
	submitPath   = "/api/v1/requests/submit"

	labelEnvironment = "environment"
	labelTeam        = "team"
	valueProd        = "prod"
	valueRocket      = "rocket"
)

const enrollSubmitResponse = `{"module":"webra","workflow":"enroll","_id":"enroll-request-id","holderId":"holder",
	"lastModificationDate":1,"profile":"issuer","registrationDate":1,"removeAt":1,"status":"pending","template":{}}`

// submittedLabel is a label of the request sent to Horizon. Value is nil when the label is sent
// without a value.
type submittedLabel struct {
	Label string  `json:"label"`
	Value *string `json:"value"`
}

// enrollWithTemplateLabels runs SubmitEnrollRequest against a Horizon whose enroll template holds
// templateLabels (the JSON array of the "labels" field, or "" for no field). It returns the
// labels of the submitted request, whether a request was submitted, the CertificateRequest and
// the error.
func enrollWithTemplateLabels(t *testing.T, templateLabels string, labels []horizonlabel.Label) ([]submittedLabel, bool, *cmapi.CertificateRequest, error) {
	t.Helper()

	var submitted []submittedLabel
	var didSubmit bool
	issuer, spec := newIssuerForServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == templatePath:
			template := `{}`
			if templateLabels != "" {
				template = `{"labels":` + templateLabels + `}`
			}
			_, _ = w.Write([]byte(`{"module":"webra","workflow":"enroll","profile":"issuer","template":` + template + `}`))
		case r.Method == http.MethodPost && r.URL.Path == submitPath:
			didSubmit = true
			var body struct {
				Template struct {
					Labels []submittedLabel `json:"labels"`
				} `json:"template"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Errorf("cannot read the submitted request: %v", err)
			}
			submitted = body.Template.Labels
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(enrollSubmitResponse))
		default:
			http.NotFound(w, r)
		}
	}))

	certificateRequest := &cmapi.CertificateRequest{
		ObjectMeta: metav1.ObjectMeta{Name: "labels-to-enroll", Namespace: testNamespace},
		Spec:       cmapi.CertificateRequestSpec{Request: []byte("dummy-csr")},
	}
	_, err := issuer.SubmitEnrollRequest(context.Background(), spec, labels, nil, nil, nil, certificateRequest)
	return submitted, didSubmit, certificateRequest, err
}

func value(v string) *string { return &v }

// The labels of the Horizon template are merged with the labels of the issuer: a template label
// the issuer does not set is kept, a template label the issuer sets takes its value, and a label
// the template does not define is added after the labels of the template.
func TestSubmitEnrollRequestMergesTheTemplateLabels(t *testing.T) {
	tests := []struct {
		name           string
		templateLabels string
		labels         []horizonlabel.Label
		want           []submittedLabel
	}{
		{
			name:           "template label kept with its value",
			templateLabels: `[{"label":"environment","value":"staging"}]`,
			labels:         []horizonlabel.Label{{Key: labelTeam, Value: valueRocket}},
			want:           []submittedLabel{{Label: labelEnvironment, Value: value("staging")}, {Label: labelTeam, Value: value(valueRocket)}},
		},
		{
			name:           "template label kept without a value",
			templateLabels: `[{"label":"environment"}]`,
			labels:         []horizonlabel.Label{{Key: labelTeam, Value: valueRocket}},
			want:           []submittedLabel{{Label: labelEnvironment}, {Label: labelTeam, Value: value(valueRocket)}},
		},
		{
			name:           "template label overridden by the issuer",
			templateLabels: `[{"label":"environment","value":"staging"},{"label":"application"}]`,
			labels:         []horizonlabel.Label{{Key: labelEnvironment, Value: valueProd}},
			want:           []submittedLabel{{Label: labelEnvironment, Value: value(valueProd)}, {Label: "application"}},
		},
		{
			name:   "no template label",
			labels: []horizonlabel.Label{{Key: labelEnvironment, Value: valueProd}, {Key: labelTeam, Value: valueRocket}},
			want:   []submittedLabel{{Label: labelEnvironment, Value: value(valueProd)}, {Label: labelTeam, Value: value(valueRocket)}},
		},
		{
			name:           "no issuer label",
			templateLabels: `[{"label":"environment","value":"staging"}]`,
			want:           []submittedLabel{{Label: labelEnvironment, Value: value("staging")}},
		},
		{
			name: "no label at all",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, didSubmit, _, err := enrollWithTemplateLabels(t, tc.templateLabels, tc.labels)
			if err != nil {
				t.Fatalf("SubmitEnrollRequest() error = %v", err)
			}
			if !didSubmit {
				t.Fatal("expected the request to be submitted")
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("submitted labels = %s, want %s", describeLabels(got), describeLabels(tc.want))
			}
		})
	}
}

// A label horizonlabel refuses is not sent to Horizon: the request is marked invalid with the
// reason, like a request Horizon refuses.
func TestSubmitEnrollRequestRefusesAnInvalidLabel(t *testing.T) {
	tests := []struct {
		name   string
		label  horizonlabel.Label
		reason error
	}{
		{name: "empty key", label: horizonlabel.Label{Key: "", Value: valueProd}, reason: horizonlabel.ErrEmptyKey},
		{name: "empty value", label: horizonlabel.Label{Key: labelEnvironment, Value: ""}, reason: horizonlabel.ErrEmptyValue},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, didSubmit, certificateRequest, err := enrollWithTemplateLabels(t, `[{"label":"environment"}]`, []horizonlabel.Label{tc.label})
			if !errors.Is(err, horizonlabel.ErrInvalidLabel) || !errors.Is(err, tc.reason) {
				t.Fatalf("SubmitEnrollRequest() error = %v, want %v and %v", err, horizonlabel.ErrInvalidLabel, tc.reason)
			}
			if didSubmit {
				t.Error("an invalid label must not be submitted to Horizon")
			}
			condition := cmutil.GetCertificateRequestCondition(certificateRequest, cmapi.CertificateRequestConditionInvalidRequest)
			if condition == nil || condition.Status != cmmeta.ConditionTrue || condition.Reason != cmapi.CertificateRequestReasonFailed {
				t.Fatalf("expected an InvalidRequest condition, got %+v", certificateRequest.Status.Conditions)
			}
			if !strings.Contains(condition.Message, tc.reason.Error()) {
				t.Errorf("condition message = %q, want the reason %q", condition.Message, tc.reason)
			}
		})
	}
}

func describeLabels(labels []submittedLabel) string {
	parts := make([]string, 0, len(labels))
	for _, l := range labels {
		if l.Value == nil {
			parts = append(parts, l.Label+"=<nil>")
		} else {
			parts = append(parts, l.Label+"="+*l.Value)
		}
	}
	return "[" + strings.Join(parts, " ") + "]"
}
