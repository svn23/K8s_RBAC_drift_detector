# Security Policy

## Supported versions

| Version | Supported |
|---------|-----------|
| latest (main) | ✅ |
| older tags | ❌ — please upgrade |

## Reporting a vulnerability

**Do not open a public GitHub issue for security vulnerabilities.**

Email **security@yourorg.io** with:

1. A description of the vulnerability and its potential impact.
2. Steps to reproduce or a minimal proof-of-concept.
3. Any suggested mitigations you already have in mind.

You will receive an acknowledgement within **48 hours** and a resolution timeline within **7 days**.

## Scope

Things that are in scope:

- Privilege escalation via the tool's own in-cluster ServiceAccount
- Bypass of the OPA policy gate
- Incorrect effective-permission resolution (false negatives in drift detection)
- Sensitive data exposure via the bbolt database or Slack alerts
- Supply-chain issues in the container image

Things that are out of scope:

- Vulnerabilities in the Kubernetes cluster itself
- Findings that require cluster-admin to exploit (you already have everything)
