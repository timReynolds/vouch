# Vouch deployment

Helm chart for running Vouch as a Distroless `nonroot` workload on Kubernetes.

## Install

```sh
helm install vouch deploy/helm/ \
  --namespace vouch --create-namespace \
  -f my-values.yaml
```

`my-values.yaml` only needs to override what differs from `deploy/helm/values.yaml`. Every key under `server`, `ecosystems`, `policy`, `audit`, and `cache` mirrors `config.example.yaml` and is rendered into a ConfigMap mounted at `/etc/vouch/config.yaml`.

The chart exposes vouch as a `ClusterIP` Service on port `18080` by default. There is no Ingress; expose the Service via your preferred ingress controller or `kubectl port-forward svc/vouch 18080:18080`.

## Postgres audit driver

When `audit.driver=postgres`, you must reference an existing Secret holding the DSN — credentials are never read from `values.yaml`. Create the Secret first:

```sh
kubectl create secret generic vouch-pg \
  --from-literal=dsn='postgres://vouch:s3cret@pg.example/vouch?sslmode=require'
```

Then install:

```sh
helm install vouch deploy/helm/ \
  --set audit.driver=postgres \
  --set audit.dsnSecretName=vouch-pg
```

A pre-install / pre-upgrade `Job` runs the Vouch binary with `-migrate` against that DSN, applying the embedded SQL migrations. The Job uses Helm hooks (`helm.sh/hook: pre-install,pre-upgrade`, `helm.sh/hook-delete-policy: before-hook-creation,hook-succeeded`) so it re-runs cleanly on each upgrade and is garbage-collected on success.

If you enable `trustState.driver=postgres`, also set `audit.driver=postgres`; the chart reuses the audit DSN for trust state so both tables are created by the same migration job.

## Object store backend

The cold cache uses [gocloud.dev/blob](https://gocloud.dev/howto/blob/). To switch backend, set `cache.objectStore.url` (this takes precedence over `driver`/`root`):

```yaml
cache:
  objectStore:
    url: "s3://my-vouch-cache?region=us-east-1"
```

Cloud backends require building the image with `-tags=cloud` (see the top-level README) and credentials. Reference an existing Secret containing env vars (e.g. `AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY`) via `cache.objectStore.credentialsSecretName` — it is projected with `envFrom.secretRef` onto the vouch container. Never embed cloud credentials in `values.yaml`.

For filesystem-backed cache in-cluster, enable `persistence.enabled=true` so `/var/lib/vouch` is a PVC.
