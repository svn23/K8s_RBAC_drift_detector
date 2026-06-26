# Contributing

Thanks for your interest. This document covers everything you need to go from zero to a merged PR.

## Prerequisites

- Go 1.22+
- Docker (for image builds and kind-based integration tests)
- [kind](https://kind.sigs.k8s.io/) (optional, for `make kind-up`)
- [golangci-lint](https://golangci-lint.run/usage/install/) v1.57+

## Setup

```bash
git clone https://github.com/yourorg/rbacdrift
cd rbacdrift
go mod download
make build
```

## Running tests

```bash
make test       # unit tests with race detector
make lint       # golangci-lint
make integration  # requires a live kubeconfig context
```

## Project layout

```
cmd/            # main entrypoint + all cobra commands
internal/
  collector/    # parallel client-go list calls → Snapshot
  permissions/  # aggregation expansion + transitive binding resolution
  baseline/     # bbolt store, semantic diff engine
  scoring/      # MITRE-weighted risk scoring
  policy/       # embedded OPA/Rego gate
  alert/        # Slack webhook formatter
  export/       # OCSF JSON + CSV writers
  metrics/      # Prometheus instrumentation
deploy/         # Kubernetes manifests
policies/       # Rego source (also embedded in the binary)
```

## Conventions

- **No write verbs** — the in-cluster ServiceAccount must stay read-only forever. Any PR that touches `deploy/cronjob.yaml` to add a write verb will be closed.
- **No external state** — v1 uses only bbolt. Do not add a database dependency.
- **Tests for new scoring rules** — every new entry in `weightTable` needs a unit test.
- **Error wrapping** — use `fmt.Errorf("context: %w", err)`, never `errors.New` on a wrapped error.
- Standard `gofmt` / `goimports` formatting. The lint CI will catch it.

## Submitting a PR

1. Fork and create a branch: `git checkout -b feat/your-feature`
2. Make your changes, add tests.
3. `make test lint` must pass locally.
4. Open a PR against `main`. Fill in the PR template.
5. One approving review from a maintainer is required to merge.

## Commit messages

Use [Conventional Commits](https://www.conventionalcommits.org/):

```
feat(scoring): add statefulset write weight
fix(collector): handle empty namespace in RoleBinding
docs: update CLI reference table
```
