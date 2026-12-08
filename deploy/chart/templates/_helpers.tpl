{{/*
Expand the name of the chart.
*/}}
{{- define "horizon-issuer.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Create a default fully qualified app name.
We truncate at 63 chars because some Kubernetes name fields are limited to this (by the DNS naming spec).
If release name contains chart name it will be used as a full name.
*/}}
{{- define "horizon-issuer.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{/*
Namespace for generated references.
Always uses the Helm release namespace.
*/}}
{{- define "horizon-issuer.namespaceName" -}}
{{- .Release.Namespace }}
{{- end }}

{{/*
Resource name with proper truncation for Kubernetes 63-character limit.
Takes a dict with:
  - .suffix: Resource name suffix (e.g., "metrics", "webhook")
  - .context: Template context (root context with .Values, .Release, etc.)
Dynamically calculates safe truncation to ensure total name length <= 63 chars.
*/}}
{{- define "horizon-issuer.resourceName" -}}
{{- $fullname := include "horizon-issuer.fullname" .context }}
{{- $suffix := .suffix }}
{{- $maxLen := sub 62 (len $suffix) | int }}
{{- if gt (len $fullname) $maxLen }}
{{- printf "%s-%s" (trunc $maxLen $fullname | trimSuffix "-") $suffix | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" $fullname $suffix | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}

{{/*
Namespace where the controller reads the Secrets of ClusterIssuers.
Takes the value of --cluster-resource-namespace from manager.args, in either the
"--flag=value" or the "--flag value" form, with one or two dashes. When the flag
is repeated, the last value wins, as in the controller. Without the flag, or with
an empty value, the controller uses its own namespace: the release namespace.
*/}}
{{- define "horizon-issuer.clusterResourceNamespace" -}}
{{- $namespace := "" }}
{{- $takeNext := false }}
{{- range .Values.manager.args }}
{{- $arg := toString . }}
{{- if $takeNext }}
{{- $namespace = $arg }}
{{- $takeNext = false }}
{{- else if or (eq $arg "--cluster-resource-namespace") (eq $arg "-cluster-resource-namespace") }}
{{- $takeNext = true }}
{{- else if regexMatch "^--?cluster-resource-namespace=" $arg }}
{{- $namespace = regexReplaceAll "^--?cluster-resource-namespace=" $arg "" }}
{{- end }}
{{- end }}
{{- default .Release.Namespace $namespace }}
{{- end }}
