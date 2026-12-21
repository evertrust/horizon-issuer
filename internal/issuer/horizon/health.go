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
	"time"

	"github.com/evertrust/horizon-go/v2"
	horizonapi "github.com/evertrust/horizon-issuer/api/v1beta1"
	"github.com/evertrust/trustcore/horizonclient"
	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/log"
)

// healthCheckTimeout bounds a health check, so a Horizon that does not answer
// does not block the reconcile of the issuer.
const healthCheckTimeout = 30 * time.Second

type HealthChecker interface {
	Check(ctx context.Context) error
}

type HealthCheckerBuilder func(logr.Logger, *horizonapi.IssuerSpec, corev1.Secret) (*HorizonHealthChecker, error)

func HealthCheckerFromIssuer(logger logr.Logger, issuerSpec *horizonapi.IssuerSpec, secret corev1.Secret) (*HorizonHealthChecker, error) {
	client, err := ClientFromIssuer(logger, issuerSpec, secret)
	if err != nil {
		return nil, err
	}

	return &HorizonHealthChecker{Client: client}, nil
}

type HorizonHealthChecker struct {
	Client *horizon.APIClient
}

// Check pings Horizon with the credentials of the issuer, within
// healthCheckTimeout. Horizon is healthy only when it returns the principal
// of the credentials.
//
// The error wraps the trustcore horizonclient sentinel errors: test it with
// errors.Is and horizonclient.ErrUnreachable (Horizon did not answer),
// horizonclient.ErrAuthRefused (Horizon refused the credentials),
// horizonclient.ErrNoPrincipal (a success status without a principal: an
// anonymous access, or a URL that does not point to Horizon) or
// horizonclient.ErrPingFailed (any other failure).
func (o *HorizonHealthChecker) Check(ctx context.Context) error {
	if o.Client == nil {
		return horizonclient.ErrNoClient
	}
	logger := log.Log.
		WithName("horizon.healthcheck").
		WithValues("url", o.Client.GetConfig().Host)

	defer o.Client.CloseIdleConnections()

	ctx, cancel := context.WithTimeout(ctx, healthCheckTimeout)
	defer cancel()

	if _, err := horizonclient.Ping(ctx, o.Client); err != nil {
		logger.V(1).Info("Horizon ping failed", "error", err.Error())
		if errors.Is(err, horizonclient.ErrNoPrincipal) {
			return fmt.Errorf("%w: check that the URL points to Horizon and that the credentials are sent", err)
		}
		return err
	}
	logger.V(1).Info("Horizon ping succeeded")
	return nil
}
