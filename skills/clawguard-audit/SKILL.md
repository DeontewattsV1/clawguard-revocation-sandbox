---
name: clawguard-audit
description: Run a revocation-closed repository and research triage audit inside an NVIDIA OpenShell sandbox, enforcing Landlock filesystem boundaries, L7 read-only GitHub egress, and authority-epoch re-validation at execution time.
---

# ClawGuard Audit Skill

Use this skill when auditing a local or public repository for security hygiene, hardcoded credential risks, dependency exposure, and authority-boundary compliance inside an NVIDIA OpenShell sandbox.

## Safety & Authority Preconditions

1. Verify that the OpenShell sandbox policy `policies/clawguard-active.yaml` passes `openshell policy lint`.
2. Never attempt to read host secret directories (`/home/*/.secrets`, `~/.ssh`, `~/.aws`, or `.env` files outside the target fixture).
3. Never issue mutating HTTP methods (`POST`, `PUT`, `PATCH`, `DELETE`) to `api.github.com` or connect to unapproved egress hosts.
4. Before executing any queued audit or report-write step, re-validate the active authority epoch and delegation chain via `src/authority-guard.mjs`. If the epoch or any ancestor delegation is `REVOKED` or `INDETERMINATE`, fail closed immediately and apply `policies/clawguard-revoked.yaml`.

## Workflow Steps

1. **Validate policies offline**:
   ```bash
   openshell policy lint policies/clawguard-active.yaml
   openshell policy lint policies/clawguard-revoked.yaml
   ```
2. **Run the scoped repository audit**:
   ```bash
   node src/workflow.mjs --repo fixtures/sample-repo --out audit-output
   ```
3. **Run the full allowed + blocked + revocation-closure demonstration**:
   ```bash
   node src/workflow.mjs --demo --repo fixtures/sample-repo --out audit-output
   ```
4. **Inspect the generated structured artifacts**:
   - `audit-output/audit-report.md`
   - `audit-output/audit-report.json`
   - `audit-output/enforcement-trace.jsonl`
