# kubedelos documentation

Start with [Install](install.md), then read what fits how you run kubedelos. The
[README](https://github.com/k8s-servant/kubedelos#readme) gives the overview.

## Getting started

- [Install](install.md): requirements, installing on your machine or in a cluster, cluster permissions, registry
  logins, where files are kept, upgrading and uninstalling.
- [Configuration](configuration.md): every `KUBEDELOS_*` setting and its default.

## Using kubedelos

- [The local web UI](ui.md): what each page shows, contexts, using it on a remote machine.
- [Risk score](risk-score.md): how the fix-first order is worked out, and the CISA KEV and EPSS feeds behind it.
- [Attack-surface facts](attack-surface.md): what each scan records about a workload's exposure, host access and RBAC
  rights, and what "unknown" means.
- [Owner reports by email](owner-reports.md): the weekly to-do email to each namespace's owners, the first dry run, SMTP
  and the preview.
- [Ask your agent](mcp.md): `kubedelos mcp`, the read-only MCP server for Claude Code, VS Code Copilot and others.

## Running it in a cluster

- [Running kubedelos in a cluster](in-cluster.md): the Helm chart's values, storage, exposing the UI, the security
  model in a cluster.
- [Example: oauth2-proxy behind Envoy Gateway](exposure-oauth2-proxy-envoy-gateway.md): a sign-in proxy in front of
  the UI.

## Private registries in a cluster

- [Azure Container Registry from AKS](registries/acr.md)
- [Amazon ECR from EKS](registries/ecr.md)
- [Google Artifact Registry from GKE](registries/gar.md)
- [Pull secrets and Docker configs](registries/pull-secrets.md)

On your machine, kubedelos uses your Docker logins; see [Install](install.md#private-registries).

## How it works

- [How a scan works](how-scans-work.md): the inventory, what a scan covers, the caches and DBs, parallelism, time
  limits, failures and tuning a slow scan.

## Security

- [Security model](security-model.md): read-only cluster access, credentials, what leaves your machine, what is stored,
  and how the local UI and the chart are locked down.
- [Verifying a release](verifying-releases.md): the PyPI attestations, the cosign signatures of the image and the
  chart, and the image's SBOM and provenance.

## Project

- [Contributing](https://github.com/k8s-servant/kubedelos/blob/main/CONTRIBUTING.md)
- [Security policy](https://github.com/k8s-servant/kubedelos/security/policy)
- [Changelog](https://github.com/k8s-servant/kubedelos/blob/main/CHANGELOG.md)
