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

// Package chart checks the RBAC that the Helm chart renders.
package chart

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/util/yaml"
)

const (
	releaseName      = "horizon-issuer"
	releaseNamespace = "horizon-issuer-system"
	managerRole      = "horizon-issuer-manager-role"
	secretsRole      = "horizon-issuer-manager-secrets-role"
	serviceAccount   = "horizon-issuer-controller-manager"
	// certNamespace is the --cluster-resource-namespace that the values of some tests set.
	certNamespace = "cert-ns"
)

// renderedRBAC holds the RBAC objects of one `helm template` run.
type renderedRBAC struct {
	managerRole  *rbacv1.ClusterRole
	roles        map[string]rbacv1.Role        // by namespace
	roleBindings map[string]rbacv1.RoleBinding // by namespace
}

// render runs `helm template` on the chart with the given values and returns its RBAC objects.
func render(t *testing.T, values string) renderedRBAC {
	t.Helper()

	helm, err := exec.LookPath("helm")
	if err != nil {
		t.Skip("helm is not in PATH: run the tests through mise")
	}

	// Values go through stdin: helm splits --values paths on commas.
	cmd := exec.Command(helm, "template", releaseName, filepath.Join("..", "..", "deploy", "chart"),
		"--namespace", releaseNamespace, "--values", "-")
	cmd.Stdin = strings.NewReader(values)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	output, err := cmd.Output()
	if err != nil {
		t.Fatalf("helm template failed: %v\n%s", err, stderr.String())
	}

	rbac := renderedRBAC{
		roles:        map[string]rbacv1.Role{},
		roleBindings: map[string]rbacv1.RoleBinding{},
	}
	decoder := yaml.NewYAMLOrJSONDecoder(bytes.NewReader(output), 4096)
	for {
		var raw struct {
			Kind     string `json:"kind"`
			Metadata struct {
				Name      string `json:"name"`
				Namespace string `json:"namespace"`
			} `json:"metadata"`
		}
		var doc map[string]any
		if err := decoder.Decode(&doc); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			t.Fatalf("cannot decode the rendered chart: %v", err)
		}
		if doc == nil {
			continue
		}
		decodeInto(t, doc, &raw)

		switch {
		case raw.Kind == "ClusterRole" && raw.Metadata.Name == managerRole:
			var role rbacv1.ClusterRole
			decodeInto(t, doc, &role)
			rbac.managerRole = &role
		case raw.Kind == "Role" && raw.Metadata.Name == secretsRole:
			if _, ok := rbac.roles[raw.Metadata.Namespace]; ok {
				t.Errorf("Role %s rendered twice in namespace %s", secretsRole, raw.Metadata.Namespace)
			}
			var role rbacv1.Role
			decodeInto(t, doc, &role)
			rbac.roles[raw.Metadata.Namespace] = role
		case raw.Kind == "RoleBinding" && raw.Metadata.Name == secretsRole+"binding":
			var binding rbacv1.RoleBinding
			decodeInto(t, doc, &binding)
			rbac.roleBindings[raw.Metadata.Namespace] = binding
		}
	}

	if rbac.managerRole == nil {
		t.Fatalf("ClusterRole %s not rendered", managerRole)
	}
	return rbac
}

// decodeInto converts a decoded YAML document into a typed object.
func decodeInto(t *testing.T, doc map[string]any, into any) {
	t.Helper()
	data, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("cannot encode the rendered document: %v", err)
	}
	if err := json.Unmarshal(data, into); err != nil {
		t.Fatalf("cannot decode %T: %v", into, err)
	}
}

func grantsSecretGet(rules []rbacv1.PolicyRule) bool {
	for _, rule := range rules {
		if slices.Contains(rule.APIGroups, "") && slices.Contains(rule.Resources, "secrets") &&
			slices.Contains(rule.Verbs, "get") {
			return true
		}
	}
	return false
}

func grantsSecretAccess(rules []rbacv1.PolicyRule) bool {
	for _, rule := range rules {
		if slices.Contains(rule.APIGroups, "") && slices.Contains(rule.Resources, "secrets") {
			return true
		}
	}
	return false
}

func TestSecretAccessDefaultsToEveryNamespace(t *testing.T) {
	rbac := render(t, "")

	if !grantsSecretGet(rbac.managerRole.Rules) {
		t.Errorf("ClusterRole %s should grant get on secrets by default", managerRole)
	}
	if len(rbac.roles) != 0 || len(rbac.roleBindings) != 0 {
		t.Errorf("no namespaced Secret Role expected by default, got Roles in %v and RoleBindings in %v",
			keys(rbac.roles), keys(rbac.roleBindings))
	}
}

func TestSecretAccessRestrictedToNamespaces(t *testing.T) {
	tests := []struct {
		name       string
		values     string
		namespaces []string
	}{
		{
			name: "release namespace only",
			values: `
secretAccess:
  restrictToNamespaces: true
`,
			namespaces: []string{releaseNamespace},
		},
		{
			name: "issuer namespaces, release namespace listed again",
			values: `
secretAccess:
  restrictToNamespaces: true
  issuerNamespaces: [team-a, team-b, horizon-issuer-system]
`,
			namespaces: []string{releaseNamespace, "team-a", "team-b"},
		},
		{
			name: "cluster resource namespace set with --flag=value",
			values: `
manager:
  args: [--leader-elect, --cluster-resource-namespace=cert-ns]
secretAccess:
  restrictToNamespaces: true
  issuerNamespaces: [team-a]
`,
			namespaces: []string{certNamespace, "team-a"},
		},
		{
			name: "cluster resource namespace set with --flag value",
			values: `
manager:
  args: [--leader-elect, --cluster-resource-namespace, cert-ns]
secretAccess:
  restrictToNamespaces: true
`,
			namespaces: []string{certNamespace},
		},
		{
			name: "cluster resource namespace repeated: the last one wins",
			values: `
manager:
  args: [-cluster-resource-namespace=first, --leader-elect, -cluster-resource-namespace=cert-ns]
secretAccess:
  restrictToNamespaces: true
`,
			namespaces: []string{certNamespace},
		},
		{
			name: "empty cluster resource namespace falls back to the release namespace",
			values: `
manager:
  args: [--cluster-resource-namespace=]
secretAccess:
  restrictToNamespaces: true
`,
			namespaces: []string{releaseNamespace},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rbac := render(t, tt.values)

			if grantsSecretAccess(rbac.managerRole.Rules) {
				t.Errorf("ClusterRole %s should not grant access to secrets when restricted", managerRole)
			}

			if got := keys(rbac.roles); !slices.Equal(got, sorted(tt.namespaces)) {
				t.Errorf("Roles rendered in %v, want %v", got, sorted(tt.namespaces))
			}
			if got := keys(rbac.roleBindings); !slices.Equal(got, sorted(tt.namespaces)) {
				t.Errorf("RoleBindings rendered in %v, want %v", got, sorted(tt.namespaces))
			}

			for namespace, role := range rbac.roles {
				if len(role.Rules) != 1 || !grantsSecretGet(role.Rules) ||
					!slices.Equal(role.Rules[0].Verbs, []string{"get"}) {
					t.Errorf("Role in %s should only grant get on secrets, got %+v", namespace, role.Rules)
				}
			}
			for namespace, binding := range rbac.roleBindings {
				if binding.RoleRef.Kind != "Role" || binding.RoleRef.Name != secretsRole {
					t.Errorf("RoleBinding in %s refers to %s %s, want Role %s",
						namespace, binding.RoleRef.Kind, binding.RoleRef.Name, secretsRole)
				}
				want := rbacv1.Subject{Kind: "ServiceAccount", Name: serviceAccount, Namespace: releaseNamespace}
				if len(binding.Subjects) != 1 || binding.Subjects[0] != want {
					t.Errorf("RoleBinding in %s binds %+v, want %+v", namespace, binding.Subjects, want)
				}
			}
		})
	}
}

func keys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return sorted(out)
}

func sorted(in []string) []string {
	out := slices.Clone(in)
	slices.Sort(out)
	return out
}
