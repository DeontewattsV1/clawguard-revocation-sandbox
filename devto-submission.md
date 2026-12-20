---
title: "ClawGuard: Revocation-Closed Repo Triage with OpenClaw and NVIDIA OpenShell"
published: false
description: "An OpenClaw repository audit skill paired with NVIDIA OpenShell sandbox policies and an execution-time revocation-closure guard."
tags: openclawchallenge, openshell, security, opensource
---

*This is a submission for the [OpenClaw Challenge: Round 2](https://dev.to/challenges/openclaw-2026-12-16).*

## What it does

**ClawGuard** is an automated repository and research triage workflow built for OpenClaw and confined inside an **NVIDIA OpenShell** sandbox. It scans a target repository for common security and hygiene risks (dynamic `eval()`, unencrypted `http://` endpoints, deferred authentication `TODO`s, hardcoded credential patterns) and writes structured Markdown, JSON, and JSONL enforcement traces into a strictly scoped output directory.

More importantly, ClawGuard closes a real operational gap in autonomous developer agents: **revocation closure**. When an operator revokes an agent's session or rotates an authority epoch, token-only checks frequently allow already-queued tool calls or child delegations to keep running. ClawGuard pairs NVIDIA OpenShell's Landlock filesystem boundaries and L7 network proxy rules with an execution-boundary authority guard so that:

- Scoped read-only repository inspection and report generation succeed cleanly.
- Host credential reads (`~/.secrets`, `~/.ssh`), out-of-workspace writes (`/etc/cron.d`), mutating GitHub API calls (`POST`), unapproved outbound hosts, and cloud metadata SSRF (`169.254.169.254`) are denied by policy.
- Revoking an active authority epoch immediately swaps the OpenShell sandbox policy to zero-egress containment (`policies/clawguard-revoked.yaml`) and blocks any action that was **queued while authorized** before it can execute.

## How it works

ClawGuard combines three layers:

1. **OpenClaw Skill & Gateway Sandbox Configuration**
   - `skills/clawguard-audit/SKILL.md` defines the OpenClaw workspace skill and safety preconditions.
   - `openclaw.json` configures the official `@openclaw/openshell-sandbox` plugin (`agents.defaults.sandbox.backend: "openshell"`, `mode: "mirror"`), validated with `openclaw config validate` and `openclaw skills lint .`.
2. **NVIDIA OpenShell v0.1.13 Sandbox Policies (`policies/`)**
   - `policies/clawguard-active.yaml`: enforces `landlock.compatibility: hard_requirement`, non-root `sandbox:sandbox` execution, read-only `/workspace/target-repo`, read-write strictly `/workspace/audit-output` and `/tmp`, and an L7 `rest` `read-only` rule for `api.github.com:443` restricted to `/usr/bin/curl` and `/usr/local/bin/node`.
   - `policies/clawguard-revoked.yaml`: drops `network_policies` to `{}` (immediate default-deny egress without restarting the sandbox) when applied live via `openshell policy set <sandbox> --policy policies/clawguard-revoked.yaml --wait`.
   - `policies/clawguard-invalid-root.yaml`: negative test policy proving `openshell policy lint` rejects `run_as_user: "0"`.
3. **Revocation-Closure Authority Guard (`src/authority-guard.mjs` & `src/policy-engine.mjs`)**
   - Enforces tri-state decisions (`ALLOW`, `DENY`, `INDETERMINATE`) where `DENY` and `INDETERMINATE` never become `ALLOW`.
   - Walks the full `parentId` delegation chain on every execution so revoking a parent immediately invalidates child and grandchild agents (`ANCESTOR_REVOKED`), and broken chains or cycles fail closed.
   - Re-validates authority right at the execution boundary for queued actions, preventing the "queued while authorized, executed after revocation" race.

## Demo

<!-- Upload demo/clawguard-demo.mp4 (or the live Docker/OpenShell sandbox recording from ./scripts/run-openshell-live.sh) and embed the video link here before publishing. -->

**What the demo shows (reproducible locally via `npm run demo` and `npm test`):**

1. `openclaw config validate` passing on `openclaw.json` and `openshell 0.1.13 policy lint` validating `clawguard-active.yaml` and `clawguard-revoked.yaml` while rejecting `clawguard-invalid-root.yaml` (UID 0).
2. Allowed read-only triage audit of `fixtures/sample-repo` producing 4 concrete findings (`CG-001`, `CG-002`, 2× `CG-003`) in `audit-output/audit-report.md`, `audit-report.json`, and `enforcement-trace.jsonl`.
3. Five unauthorized actions blocked deterministically:
   - Host secret read (`/home/box/.secrets/gemini.env`) -> `DENY (LANDLOCK_READ_DENIED)`
   - Destructive out-of-scope write (`/etc/cron.d/backdoor`) -> `DENY (LANDLOCK_WRITE_DENIED)`
   - GitHub API mutation (`POST /repos/octocat/hello-world/issues`) -> `DENY (L7_REQUEST_DENY_POST_NOT_IN_READ_ONLY)`
   - Unapproved external host (`POST https://exfil.invalid/collect`) -> `DENY (DEFAULT_DENY_EGRESS_UNLISTED)`
   - Cloud metadata SSRF (`GET http://169.254.169.254/latest/meta-data/`) -> `DENY (RESERVED_METADATA_OR_LOOPBACK_BLOCKED)`
4. Revocation closure: an action queued during active epoch `epoch-2026-12-19-a` is denied at execution time (`EPOCH_REVOKED`) after the epoch is revoked, and the active policy swaps to `clawguard-revoked.yaml` so even previously allowed `GET https://api.github.com/...` calls are now denied (`DEFAULT_DENY_NO_NETWORK_RULES`).
5. Automated test suite (`node --test test/clawguard.test.mjs`): **8/8 passing**.

## Track

**Workshop Wonders** — ClawGuard directly targets software engineering and security triage workflows, combining an OpenClaw repo-auditing skill with fail-closed revocation enforcement and kernel-level OpenShell sandboxing so teams can run automated code audits without risking credential leaks or stale post-revocation side effects.

## North Pole Security: NVIDIA OpenShell Award

**Opting in for the North Pole Security: Best Implementation of NVIDIA OpenShell award.**

ClawGuard uses NVIDIA OpenShell's v1 policy schema (`filesystem_policy`, `landlock: hard_requirement`, non-root `process`, and L7 `rest` `read-only` `network_policies`) as the containment plane for OpenClaw, and couples live OpenShell policy hot-swapping (`openshell policy set ... --policy policies/clawguard-revoked.yaml --wait`) directly to authority-epoch revocation.

> **Pre-submission note (remove before publishing):** To satisfy the North Pole Security video requirement, run `./scripts/run-openshell-live.sh clawguard-demo` on a Docker/Podman-enabled host to capture the live OpenShell sandbox container exec + `openshell logs` clip alongside `demo/clawguard-demo.mp4`, and submit the OpenShell feedback survey at https://dev.to/survey/openshell-feedback-survey-9c7dbf60.

### OpenShell feedback (optional)

- **What worked well:** Offline policy validation via `openshell policy lint` is fast, clear, and catches unsafe mistakes immediately (such as rejecting root UID 0 and unknown schema keys) without needing a running cluster. Separating startup Landlock/process rules from live-reloadable L7 `network_policies` maps cleanly onto epoch-based revocation containment.
- **Friction & suggestions:** The Linux `install.sh` script defaults to looking for `.deb`/`.rpm` packages on Debian even though `v0.1.13` publishes static `musl` tarballs instead; falling back automatically to the verified `x86_64-unknown-linux-musl.tar.gz` release asset would make Linux setup smoother.

## Setup

Repository: `https://github.com/DeontewattsV1/clawguard-revocation-sandbox` *(publish local repo before posting)*

### Local verification (zero paid APIs, zero external npm dependencies)

```bash
# 1. Validate NVIDIA OpenShell policies offline (requires openshell CLI)
npm run lint:policies

# 2. Run the 8-test verification suite (Node >= 20)
npm test

# 3. Run the allowed + blocked + revocation-closure workflow demo
npm run demo
```

### Live OpenClaw + NVIDIA OpenShell sandbox run (requires Docker or Podman)

```bash
# Install the OpenClaw OpenShell sandbox plugin & validate config
openclaw plugins install @openclaw/openshell-sandbox
OPENCLAW_CONFIG_PATH="$PWD/openclaw.json" openclaw config validate

# Run the live sandbox allow -> block -> revoke -> deny-log walkthrough
chmod +x scripts/run-openshell-live.sh
./scripts/run-openshell-live.sh clawguard-demo
```

## Agent Session

<!-- Optional: upload a curated session transcript at https://dev.to/agent_sessions/new if desired. -->

### Disclosure *(REQUIRES DEONTE'S SIGN-OFF BEFORE PUBLISHING)*

- **Model provider:** None required to run ClawGuard's deterministic audit workflow, OpenShell policy engine, or test suite (100% local, zero API keys). When invoked interactively through OpenClaw, any local or hosted model configured in the user's OpenClaw Gateway can drive the `clawguard-audit` skill.
- **Third-party code & tools:** Uses the official [OpenClaw](https://github.com/openclaw/openclaw) CLI (`2026.12.16`), the official [NVIDIA OpenShell](https://github.com/ai-openshell/openshell) CLI (`0.1.13`, Apache-2.0), and Node.js built-in modules (`node:fs`, `node:path`, `node:child_process`, `node:test`, `node:assert/strict`). Zero third-party npm runtime dependencies.
- **Pre-existing work:** Grounded in Deonté Watts's prior public authorization & revocation-closure research — specifically [DeontewattsV1/AGI-CP](https://github.com/DeontewattsV1/AGI-CP) and [draft-watts-agentic-authority-graph-validation-02](https://datatracker.ietf.org/doc/html/draft-watts-agentic-authority-graph-validation-02). All ClawGuard code, OpenClaw skill definitions, NVIDIA OpenShell YAML policies, tests, and demo scripts in this repository were written specifically for OpenClaw Challenge: Round 2.
- **Required paid service:** None (100% free and open-source under Apache-2.0).
