# rbacdrift

[![CI](https://github.com/yourorg/rbacdrift/actions/workflows/ci.yml/badge.svg)](https://github.com/yourorg/rbacdrift/actions/workflows/ci.yml)
[![Release](https://github.com/yourorg/rbacdrift/actions/workflows/release.yml/badge.svg)](https://github.com/yourorg/rbacdrift/actions/workflows/release.yml)
[![Security](https://github.com/yourorg/rbacdrift/actions/workflows/security.yml/badge.svg)](https://github.com/yourorg/rbacdrift/actions/workflows/security.yml)
[![Go Report Card](https://goreportcard.com/badge/github.com/yourorg/rbacdrift)](https://goreportcard.com/report/github.com/yourorg/rbacdrift)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Go 1.22+](https://img.shields.io/badge/Go-1.22+-00ADD8?logo=go)](go.mod)

**Kubernetes RBAC drift detector.** Resolves effective permissions per subject — including aggregated ClusterRoles and transitive bindings — diffs them against a signed baseline, scores findings against MITRE RBAC escalation primitives, and gates on an embedded OPA/Rego policy bundle.

---

## Why this exists

Stock `kubectl diff` compares RBAC *objects*. That misses the two things that actually matter:

1. **Aggregated ClusterRoles** — the built-in `view`/`edit`/`admin` roles, and any custom ones using `aggregationRule.clusterRoleSelectors`, grow silently when *any* matching ClusterRole is created. Nobody touched the binding, but the role gained rules.
2. **Transitive grants** — a subject's true permissions are the union across every Role and ClusterRole reachable through every binding that names it. A one-line RoleBinding change can cascade.

`rbacdrift` diffs *effective permissions per subject*, not objects. Every finding is attributed to the exact Role/Binding that introduced it — which makes the Slack alert actionable rather than just "something changed".

---

## Architecture

```
cluster ──► collector ──► permissions resolver ──► baseline diff ──► scoring ──► alerts / SIEM
                                │                         │
                                └──► OPA policy gate ─────┘
```

| Component | What it does |
|---|---|
| **Collector** | Parallel `client-go` list calls for Roles, ClusterRoles, RoleBindings, ClusterRoleBindings |
| **Permissions resolver** | Expands aggregation label selectors, walks transitive bindings, produces a `subject → []Tuple` map |
| **Baseline store** | `bbolt`-backed persistence — no external DB, ships in the same binary |
| **Diff engine** | Single read-transaction batch diff — added/removed tuples per subject with source attribution |
| **Scorer** | MITRE-mapped weight table with scope/subject/freshness bonuses, severity bands |
| **OPA gate** | `PreparedEvalQuery` compiled once per run — no sidecar, no OPA server |
| **Alerter** | Slack webhook, batched to one call, capped at 50 blocks |
| **Exporter** | OCSF class-3001 JSON and CSV for SIEM ingestion |

**Design invariant:** the in-cluster ServiceAccount has `get`/`list`/`watch` on RBAC resources and ServiceAccounts — zero write verbs, forever. `approve` is a CLI-only action bound to a human's kubeconfig.

---

## Quickstart

### Build

```bash
git clone https://github.com/yourorg/rbacdrift
cd rbacdrift
make build
# → ./rbacdrift
```

Or install directly:

```bash
go install github.com/yourorg/rbacdrift/cmd@latest
```

### Pre-built binaries

Download from the [releases page](https://github.com/yourorg/rbacdrift/releases) for Linux, macOS, or Windows (amd64 / arm64).

### Container image

```bash
docker pull ghcr.io/yourorg/rbacdrift:latest
```

---

## Usage

### 1. Capture a baseline

```bash
rbacdrift baseline capture --db baseline.db
# baseline captured: 142 subjects
```

This snapshots the full effective-permission state of every subject in your cluster. Run this once after an RBAC audit, or after any approved change.

### 2. Scan for drift

```bash
rbacdrift scan --db baseline.db
```

```
SEVERITY   SCORE SUBJECT                             VERB       RESOURCE        NAMESPACE                 RULE                 SOURCE
---------------------------------------------------------------------------------------------------------------------------------------
critical   100   ServiceAccount/kube-system/default  *          *               (cluster)                 wildcard grant       cluster-admin
high       70    User/ci-bot                         create     rolebindings    production                create bindings      ci-role
medium     42    ServiceAccount/default/app          exec       pods            staging                   pod exec/attach      app-debug-role
```

### 3. Scan with OPA policy gate

```bash
rbacdrift scan --policy --db baseline.db
```

Runs the Rego bundle against the live state in addition to the diff. Policy violations are reported separately and fire even on day one (no baseline needed).

### 4. Approve a delta

```bash
rbacdrift approve "User/ci-bot" \
  --by alice \
  --note "approved in #security-review issue-4421" \
  --db baseline.db
```

This promotes the current live permissions for that subject into the new baseline and writes an audit record. Only runs from the CLI with a human's kubeconfig — the in-cluster controller cannot call this.

### 5. Explain a subject

```bash
rbacdrift explain "ServiceAccount/kube-system/default"
```

```
Subject: ServiceAccount/kube-system/default

VERB                 RESOURCE                                 API GROUP       NAMESPACE                 SOURCE
------------------------------------------------------------------------
*                    *                                        *               (cluster)                 cluster-admin
get                  pods                                     ""              kube-system               pod-reader
```

### 6. Export for SIEM

```bash
# OCSF class-3001 JSON (Account Change events)
rbacdrift export --format ocsf --db baseline.db > findings.json

# CSV for spreadsheet / Splunk
rbacdrift export --format csv --db baseline.db > findings.csv
```

### 7. Watch mode

```bash
rbacdrift watch \
  --db baseline.db \
  --slack-webhook $SLACK_WEBHOOK \
  --metrics-addr :9090
```

Polls every 60 seconds, alerts on any new drift, and exposes Prometheus metrics at `/metrics`.

### 8. Audit log

```bash
rbacdrift audit --db baseline.db
```

```
TIME                           SUBJECT                                  APPROVED BY          NOTE
---------------------------------------------------------------------------------------------
2024-03-15T14:22:01Z           User/ci-bot                              alice                approved in #security-review issue-4421
```

---

## In-cluster deployment

```bash
kubectl apply -f deploy/cronjob.yaml
```

The CronJob runs `scan --policy` every 15 minutes. It needs a Slack webhook secret:

```bash
kubectl create secret generic rbacdrift-secrets \
  --namespace rbacdrift \
  --from-literal=slack-webhook=$SLACK_WEBHOOK
```

Promote baseline changes via the CLI with your personal kubeconfig — the in-cluster ServiceAccount has no write permissions and cannot run `approve`.

---

## CLI reference

| Command | Description |
|---|---|
| `baseline capture` | Snapshot current effective permissions as the trusted baseline |
| `scan` | Diff live state vs baseline, score risk, print report |
| `scan --policy` | Also run the OPA/Rego policy gate |
| `approve <subject>` | Promote a delta to baseline with audit trail (`--by` required) |
| `explain <subject>` | Print full resolved permission tree for one subject |
| `export --format json\|ocsf\|csv` | Export findings for SIEM ingestion or reporting |
| `audit` | Print the full approval audit log |
| `watch` | 60s poll loop with Prometheus `/metrics` and Slack alerts |

### Global flags

| Flag | Default | Description |
|---|---|---|
| `--db` | `rbacdrift.db` | Path to the bbolt state database |
| `--kubeconfig` | `$KUBECONFIG` | Path to kubeconfig (defaults to in-cluster SA when unset) |
| `--slack-webhook` | `$SLACK_WEBHOOK` | Slack incoming webhook URL |
| `--metrics-addr` | `:9090` | Prometheus metrics listen address (watch mode only) |

---

## Risk scoring

Each newly-granted permission tuple is scored 0–100:

```
score = min(100, weight×10 + scope_bonus + subject_bonus) × freshness_factor
```

| Bonus | Value |
|---|---|
| `scope_bonus` | +10 if cluster-scoped, +0 if namespace-scoped |
| `subject_bonus` | +20 for `system:anonymous`/`system:unauthenticated`; +10 for a `default` ServiceAccount; +10 if subject already holds elevated permissions |
| `freshness_factor` | 1.0 if new since last baseline, 0.7 if pre-existing |

### MITRE weight table

| Signal | Weight | Attack relevance |
|---|---|---|
| Wildcard verb / resource / apiGroup (`*`) | 10 | Blanket grant — enables any technique |
| `escalate` verb on ClusterRoles | 10 | Direct privilege escalation |
| `bind` verb on Roles/ClusterRoles | 9 | Escalation by binding a higher role |
| `impersonate` on users/groups/serviceaccounts | 9 | Identity impersonation |
| `create` on rolebindings/clusterrolebindings | 8 | Self-granted escalation chain |
| `create`/`patch` on webhook configurations | 8 | Admission-controller backdoor |
| `exec`/`attach` on pods | 8 | Container breakout, lateral movement |
| `get`/`list`/`watch` on cluster-scoped secrets | 7 | Credential harvesting |
| `create` on pods | 7 | Token theft via mounted SA |
| `patch`/`update` on deployments/daemonsets | 5 | Persistence, workload takeover |
| `get`/`list`/`watch` on workloads/configmaps | 2 | Discovery / recon |

### Severity bands

| Band | Score range |
|---|---|
| critical | ≥ 80 |
| high | ≥ 60 |
| medium | ≥ 35 |
| low | ≥ 15 |
| info | < 15 |

**Example:** a new ClusterRoleBinding granting `*/*` to `kube-system/default` → `(10×10) + 10 + 10 = 120 → clamped to 100 × 1.0 = 100` → **critical**.

---

## OPA policy gate

The embedded Rego bundle (`internal/policy/rbac.rego`) catches standing misconfigurations independent of drift:

```rego
deny[msg] {
  some rule in input.role.rules
  rule.verbs[_] == "*"
  msg := sprintf("ClusterRole %s grants wildcard verb", [input.role.metadata.name])
}
```

Default rules cover: wildcard verb/resource, `escalate`/`bind`/`impersonate` on non-system roles, and bindings to `system:anonymous`/`system:unauthenticated`.

To use a custom policy bundle:

```go
gate, err := policy.New(ctx, myRegoString)
```

---

## Prometheus metrics

Exposed at `/metrics` in `watch` mode:

| Metric | Type | Description |
|---|---|---|
| `rbacdrift_scan_duration_seconds` | Histogram | Full scan latency |
| `rbacdrift_findings_total{severity}` | Counter | Findings by severity band |
| `rbacdrift_risk_score{subject,namespace,kind}` | Gauge | Current score per subject |
| `rbacdrift_policy_violations_total{kind}` | Counter | Policy violations by object kind |
| `rbacdrift_baseline_age_seconds` | Gauge | Age of oldest baseline entry |

---

## Development

```bash
make test       # unit tests with race detector
make lint       # golangci-lint
make build-all  # cross-compile for linux/darwin/windows × amd64/arm64
make kind-up    # spin up a local kind cluster and deploy the CronJob
make integration  # baseline + scan against current kubeconfig context
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for the full guide.

---

## Roadmap

| Phase | Deliverable |
|---|---|
| ✅ 0 | Parallel collector, raw snapshot serialization |
| ✅ 1 | Aggregated ClusterRole expansion + transitive binding resolution |
| ✅ 2 | bbolt baseline store, semantic diff, `baseline`/`scan` commands |
| ✅ 3 | MITRE-mapped scoring, severity bands, `explain` command |
| ✅ 4 | Embedded OPA/Rego, default policy bundle |
| ✅ 5 | Slack alerting, OCSF export, `watch` mode |
| ✅ 6 | Prometheus metrics, least-privilege CronJob, `audit` command |
| 🔲 7 | Multi-cluster kubeconfig support |
| 🔲 8 | CRD-backed `RBACBaseline` resource (GitOps-friendly approval workflow) |
| 🔲 9 | AWS IAM / GCP IAM / Azure AD collectors — unified privilege graph |

---

## Security

See [SECURITY.md](SECURITY.md) for the vulnerability disclosure policy.

---

## License

Apache 2.0 — see [LICENSE](LICENSE).
