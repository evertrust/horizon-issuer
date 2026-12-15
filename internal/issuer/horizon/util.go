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
	"errors"
	"fmt"
	"strings"

	"github.com/evertrust/horizon-go/v2"
	"github.com/evertrust/horizon-go/v2/models"
	horizonapi "github.com/evertrust/horizon-issuer/api/v1beta1"
	"github.com/evertrust/trustcore/horizonclient"
	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
)

// ClientFromIssuer builds the Horizon client of an issuer. It maps the
// IssuerSpec and its authentication Secret to the trustcore options, and
// trustcore builds the client: see horizonclient.Options for how the URL, the
// CA bundle and the proxy are handled.
func ClientFromIssuer(log logr.Logger, issuerSpec *horizonapi.IssuerSpec, secret corev1.Secret) (*horizon.APIClient, error) {
	auth, err := authFromSecret(secret)
	if err != nil {
		return nil, err
	}

	opts := horizonclient.Options{
		URL:                issuerSpec.URL,
		Auth:               auth,
		InsecureSkipVerify: issuerSpec.SkipTLSVerify,
	}
	if issuerSpec.SkipTLSVerify {
		log.Info("Skipping TLS verification. Not recommended in production.")
	}
	if issuerSpec.CaBundle != nil {
		log.V(1).Info(fmt.Sprintf("Adding custom CA bundle to trust store: %q", *issuerSpec.CaBundle))
		opts.CABundlePEM = []byte(*issuerSpec.CaBundle)
	}
	if issuerSpec.Proxy != nil {
		opts.ProxyURL = *issuerSpec.Proxy
	}

	client, err := horizonclient.New(opts)
	if err != nil {
		if errors.Is(err, horizonclient.ErrMissingCredentials) || errors.Is(err, horizonclient.ErrInvalidClientCertificate) {
			return nil, fmt.Errorf("secret %s: %w", secret.Name, err)
		}
		return nil, err
	}
	return client, nil
}

// authFromSecret reads the credentials of a kubernetes.io/tls Secret (client
// certificate) or of an Opaque Secret (username and password).
func authFromSecret(secret corev1.Secret) (horizonclient.Auth, error) {
	switch secret.Type {
	case corev1.SecretTypeTLS:
		return horizonclient.ClientCertificatePEMAuth(secret.Data[corev1.TLSCertKey], secret.Data[corev1.TLSPrivateKeyKey]), nil
	case corev1.SecretTypeOpaque:
		return horizonclient.PasswordAuth(string(secret.Data["username"]), string(secret.Data["password"])), nil
	default:
		return nil, fmt.Errorf("%s: %v", "Unsupported secret type", secret.Type)
	}
}

func formatAPIError(err error) string {
	if err == nil {
		return ""
	}
	var apiErr *horizon.GenericOpenAPIError
	if errors.As(err, &apiErr) {
		if be, ok := apiErr.Model().(models.BasicError); ok {
			if msg := formatBasicError(&be); msg != "" {
				return msg
			}
		}
	}
	return err.Error()
}

func formatBasicError(be *models.BasicError) string {
	var parts []string
	if code := be.GetError(); code != "" {
		parts = append(parts, code)
	}
	summary := be.GetTitle()
	if summary == "" {
		summary = be.GetMessage()
	}
	if be.HasDetail() {
		detail := be.GetDetail()
		if summary != "" && detail != "" {
			summary = fmt.Sprintf("%s: %s", summary, detail)
		} else if detail != "" {
			summary = detail
		}
	}
	if summary != "" {
		parts = append(parts, summary)
	}
	return strings.Join(parts, " - ")
}
