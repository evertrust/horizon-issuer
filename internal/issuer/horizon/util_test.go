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
	"testing"

	"github.com/evertrust/horizon-go/v2/models"
)

const (
	errCode  = "REQ-002"
	errTitle = "Invalid Request"
)

func TestFormatBasicError(t *testing.T) {
	detail := "Label element 'environment' is mandatory | Label element 'application_name' is mandatory"

	tests := []struct {
		name string
		be   models.BasicError
		want string
	}{
		{
			name: "code title and detail",
			be: func() models.BasicError {
				be := models.BasicError{
					Error:   new(errCode),
					Title:   new(errTitle),
					Status:  new(int64(400)),
					Message: errTitle,
				}
				be.SetDetail(detail)
				return be
			}(),
			want: errCode + " - " + errTitle + ": " + detail,
		},
		{
			name: "code and title without detail",
			be: models.BasicError{
				Error: new(errCode),
				Title: new(errTitle),
			},
			want: errCode + " - " + errTitle,
		},
		{
			name: "title only",
			be: models.BasicError{
				Title: new(errTitle),
			},
			want: errTitle,
		},
		{
			name: "falls back to message when title is empty",
			be: models.BasicError{
				Error:   new("SEC-AUTH-002"),
				Message: "Invalid credentials",
			},
			want: "SEC-AUTH-002 - Invalid credentials",
		},
		{
			name: "detail only",
			be: func() models.BasicError {
				be := models.BasicError{}
				be.SetDetail(detail)
				return be
			}(),
			want: detail,
		},
		{
			name: "must not contain the upstream %!s formatting marker",
			be: func() models.BasicError {
				be := models.BasicError{
					Error: new(errCode),
					Title: new(errTitle),
				}
				be.SetDetail(detail)
				return be
			}(),
			want: errCode + " - " + errTitle + ": " + detail,
		},
		{
			name: "empty error returns empty string",
			be:   models.BasicError{},
			want: "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := formatBasicError(&tc.be)
			if got != tc.want {
				t.Errorf("formatBasicError() = %q, want %q", got, tc.want)
			}
			// Regression guard: the original v1.0.1 bug surfaced as "%!s(" in
			// the rendered string. The cleaned-up message must never contain
			// it, regardless of which fields are populated.
			if containsBadMarker(got) {
				t.Errorf("formatBasicError() leaked unrendered struct fields: %q", got)
			}
		})
	}
}

func TestFormatAPIErrorFallsBackToErrorString(t *testing.T) {
	err := errors.New("plain network error")
	if got := formatAPIError(err); got != "plain network error" {
		t.Errorf("FormatAPIError() = %q, want %q", got, "plain network error")
	}
	if got := formatAPIError(nil); got != "" {
		t.Errorf("FormatAPIError(nil) = %q, want empty string", got)
	}
}

func containsBadMarker(s string) bool {
	const marker = "%!s("
	for i := 0; i+len(marker) <= len(s); i++ {
		if s[i:i+len(marker)] == marker {
			return true
		}
	}
	return false
}
