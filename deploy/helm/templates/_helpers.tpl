{{/*
Expand the name of the chart.
*/}}
{{- define "vouch.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Create a default fully qualified app name.
If release name contains chart name it will be used as a full name.
*/}}
{{- define "vouch.fullname" -}}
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
Create chart name and version as used by the chart label.
*/}}
{{- define "vouch.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Common labels.
*/}}
{{- define "vouch.labels" -}}
helm.sh/chart: {{ include "vouch.chart" . }}
{{ include "vouch.selectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{/*
Selector labels.
*/}}
{{- define "vouch.selectorLabels" -}}
app.kubernetes.io/name: {{ include "vouch.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{/*
ServiceAccount name to use.
*/}}
{{- define "vouch.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "vouch.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{/*
Port derived from server.listenAddr (after the last ":"). Falls back to 18080.
*/}}
{{- define "vouch.containerPort" -}}
{{- $addr := .Values.server.listenAddr | default "0.0.0.0:18080" -}}
{{- $parts := splitList ":" $addr -}}
{{- $port := index $parts (sub (len $parts) 1) -}}
{{- if eq $port "" -}}18080{{- else -}}{{ $port }}{{- end -}}
{{- end }}

{{/*
Name of the ConfigMap holding rendered config.yaml.
*/}}
{{- define "vouch.configMapName" -}}
{{ include "vouch.fullname" . }}-config
{{- end }}

{{/*
Validate that an existing Secret is referenced for the Postgres DSN whenever
audit.driver=postgres. Credentials must never come from values.yaml.
*/}}
{{- define "vouch.requirePostgresSecret" -}}
{{- if and (eq .Values.audit.driver "postgres") (not .Values.audit.dsnSecretName) -}}
{{- fail "audit.dsnSecretName is required when audit.driver=postgres" -}}
{{- end -}}
{{- end }}

{{/*
Postgres trust state uses audit.dsn as its DSN in this chart. Require the
audit Postgres driver so the rendered pod does not start with an empty
trust_state.dsn.
*/}}
{{- define "vouch.validateTrustState" -}}
{{- if and (eq .Values.trustState.driver "postgres") (ne .Values.audit.driver "postgres") -}}
{{- fail "trustState.driver=postgres requires audit.driver=postgres so trust_state can reuse audit.dsn" -}}
{{- end -}}
{{- end }}

{{/*
Validate that at most one bundle source is configured. Returns the active
mode ("path" | "inline" | "configMap" | "default") so consumers don't
re-derive it.
*/}}
{{- define "vouch.policyBundleMode" -}}
{{- $b := .Values.policy.bundle -}}
{{- $set := list -}}
{{- if $b.path -}}{{- $set = append $set "path" -}}{{- end -}}
{{- if $b.inline -}}{{- $set = append $set "inline" -}}{{- end -}}
{{- if $b.configMapName -}}{{- $set = append $set "configMap" -}}{{- end -}}
{{- if gt (len $set) 1 -}}
{{- fail (printf "policy.bundle: set at most one of path/inline/configMapName (got %s)" (join ", " $set)) -}}
{{- end -}}
{{- if eq (len $set) 0 -}}default{{- else -}}{{ index $set 0 }}{{- end -}}
{{- end }}

{{/*
Container path where a bundle from configMapName is mounted.
*/}}
{{- define "vouch.policyBundleMountPath" -}}/etc/vouch/policy/policy.cel.yaml{{- end }}

{{/*
Refuse to render when replicaCount > 1 and the cache backend is pod-local.
This mirrors the binary's Validate() check so operators get a clear error
at chart-template time rather than discovering split-brain at runtime.
*/}}
{{- define "vouch.validateCache" -}}
{{- if gt (int .Values.replicaCount) 1 -}}
{{- $os := .Values.cache.objectStore -}}
{{- $podLocal := false -}}
{{- if $os.url -}}
{{- if or (hasPrefix "file://" $os.url) (hasPrefix "mem://" $os.url) -}}{{- $podLocal = true -}}{{- end -}}
{{- else -}}
{{- if or (eq $os.driver "") (eq $os.driver "filesystem") -}}{{- $podLocal = true -}}{{- end -}}
{{- end -}}
{{- if $podLocal -}}
{{- fail "replicaCount > 1 requires a shared cache: set cache.objectStore.url to s3:// / gs:// / azblob://, not a filesystem driver" -}}
{{- end -}}
{{- end -}}
{{- end }}
