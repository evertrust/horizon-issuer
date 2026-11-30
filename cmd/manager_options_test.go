/*
Copyright 2026 EVERTRUST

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

package main

import (
	"testing"

	corev1 "k8s.io/api/core/v1"
)

// The issuer only ever reads one Secret per reconcile (the Issuer's auth
// Secret) and never watches Secrets. Caching them makes the manager list and
// watch every Secret in the cluster, which needs cluster-wide list/watch RBAC
// on Secrets and holds all of them in memory.
func TestSecretsAreReadDirectlyNotCached(t *testing.T) {
	opts := managerClientOptions()
	if opts.Cache == nil {
		t.Fatal("client cache options are not set: Secrets would be served from a cluster-wide informer")
	}
	for _, obj := range opts.Cache.DisableFor {
		if _, ok := obj.(*corev1.Secret); ok {
			return
		}
	}
	t.Fatal("Secrets are not in Cache.DisableFor: the manager would list and watch every Secret in the cluster")
}
