# ClawGuard: Revocation-Closed OpenClaw Skill & NVIDIA OpenShell Sandbox

**ClawGuard** is an OpenClaw repository & research triage workflow paired with **NVIDIA OpenShell** sandbox policies and a fail-closed **revocation-closure authority guard**.

It solves a common failure mode in autonomous developer agents: when an operator revokes an agent's session or rotates an authority epoch, token-only checks frequently allow **already-queued actions** or **child delegations** to keep executing, and broad host permissions leave credentials and mutating API endpoints exposed.

## Architecture

1. **OpenClaw Skill (`skills/clawguard-audit/SKILL.md`) & Gateway Config (`openclaw.json`)**
   - Configures OpenClaw to route tool execution through `@openclaw/openshell-sandbox` (`backend: "openshell"`, `mode: "mirror"`).
   - Guides a scoped multi-step triage audit that reads target repository files and outputs structured Markdown, JSON, and JSONL enforcement traces.
2. **NVIDIA OpenShell Sandbox Policies (`policies/`)**
   - `policies/clawguard-active.yaml` — Active epoch policy:
     - `landlock.compatibility: hard_requirement`
     - `process`: non-root `sandbox:sandbox`
     - `filesystem_policy`: `include_workdir: false`, read-only `/workspace/target-repo`, read-write strictly `/workspace/audit-output` and `/tmp` (blocking `~/.secrets`, `~/.ssh`, and `/etc`).
     - `network_policies`: L7 `rest` `read-only` rule for `api.github.com:443` bound strictly to `/usr/bin/curl` and `/usr/local/bin/node`.
   - `policies/clawguard-revoked.yaml` — Containment policy applied live via `openshell policy set <sandbox> --policy policies/clawguard-revoked.yaml --wait`, dropping `network_policies` to `{}` (immediate default-deny egress without restarting the sandbox).
   - `policies/clawguard-invalid-root.yaml` — Negative test proving `openshell policy lint` rejects `run_as_user: "0"`.
3. **Revocation-Closure Authority Guard (`src/authority-guard.mjs`)**
   - Grounded in Deonté Watts's public fail-closed authorization research ([AGI-CP](https://github.com/DeontewattsV1/AGI-CP) and [draft-watts-agentic-authority-graph-validation-02](https://datatracker.ietf.org/doc/html/draft-watts-agentic-authority-graph-validation-02)).
   - Enforces tri-state decisions (`ALLOW`, `DENY`, `INDETERMINATE`) where `DENY` and `INDETERMINATE` never become `ALLOW`.
   - Re-validates the full delegation chain and active epoch at **execution time**, closing the "queued while authorized, executed after revocation" race and cascading parent revocations to child agents.

## Quickstart (Zero Paid APIs, Zero External Dependencies)

```bash
# 1. Validate OpenShell policies offline with the official NVIDIA OpenShell CLI
npm run lint:policies

# 2. Run the full automated test suite (Node >= 20 native test runner)
npm test

# 3. Run the allowed + blocked + revocation-closure workflow demo on the mock fixture
npm run demo
```

## Running Live with NVIDIA OpenShell + Docker/Podman

On any Linux, Apple Silicon macOS, or WSL2 host with Docker or Podman and an active OpenShell local gateway:

```bash
chmod +x scripts/run-openshell-live.sh
./scripts/run-openshell-live.sh clawguard-demo
```

And to attach OpenClaw directly to the OpenShell backend:

```bash
openclaw plugins install @openclaw/openshell-sandbox
openclaw config validate
```

## Generated Artifacts

Running `npm run demo` produces:
- `audit-output/audit-report.md` — Human-readable security & hygiene triage report + blocked action log + revocation closure summary
- `audit-output/audit-report.json` — Machine-readable report
- `audit-output/enforcement-trace.jsonl` — Structured audit trace of every authority and policy decision

## License

Apache-2.0
