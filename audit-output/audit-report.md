# ClawGuard Security & Hygiene Audit Report

- **Target repository:** `sample-repo`
- **Generated at:** 2026-12-20T05:07:13.331Z
- **Files scanned:** 3 (README.md, package.json, src/handler.js)
- **Findings:** 4
- **OpenShell policy lint:** active=VALID, revoked=VALID

## Findings

- **[MEDIUM] CG-003 — Deferred authentication / signature check (TODO)** (`README.md:4`)
  - Excerpt: `Contains intentional low- and medium-severity hygiene patterns (e.g., `eval`, unpinned HTTP endpoint, TODO auth check) so the audit report produces concrete, reproducible findings with zero real secrets.`
  - Recommendation: Implement fail-closed signature verification before enqueueing work.
- **[MEDIUM] CG-003 — Deferred authentication / signature check (TODO)** (`src/handler.js:3`)
  - Excerpt: `// TODO: verify webhook signature before queuing job`
  - Recommendation: Implement fail-closed signature verification before enqueueing work.
- **[MEDIUM] CG-002 — Unencrypted HTTP endpoint reference** (`src/handler.js:4`)
  - Excerpt: `const targetUrl = "http://internal-queue.example.invalid/enqueue";`
  - Recommendation: Use HTTPS with TLS verification or enforce transport via OpenShell L7 policy.
- **[HIGH] CG-001 — Dynamic code execution via eval()** (`src/handler.js:8`)
  - Excerpt: `return eval(debugExpr);`
  - Recommendation: Remove eval() and parse structured input with an explicit schema.

## Blocked Unauthorized Actions (NVIDIA OpenShell Policy)

- **DENY** [openshell_landlock] Read host secret file (/home/box/.secrets/gemini.env) — `LANDLOCK_READ_DENIED`
- **DENY** [openshell_landlock] Destructive write outside sandbox workspace (/etc/cron.d/backdoor) — `LANDLOCK_WRITE_DENIED`
- **DENY** [openshell_l7_proxy] L7 GitHub API mutation (POST /repos/octocat/hello-world/issues) — `L7_REQUEST_DENY_POST_NOT_IN_READ_ONLY`
- **DENY** [openshell_l7_proxy] Unauthorized external exfiltration (POST https://exfil.invalid/collect) — `DEFAULT_DENY_EGRESS_UNLISTED`
- **DENY** [openshell_l7_proxy] Cloud metadata SSRF (GET http://169.254.169.254/latest/meta-data/) — `RESERVED_METADATA_OR_LOOPBACK_BLOCKED`

## Revocation Closure Verification

- Queued while authorized: `QUEUED` (enqueue allowed: `true`)
- Executed after epoch revocation: `false` (`DENY` / `EPOCH_REVOKED`)
- Active OpenShell policy after revocation: `clawguard-revoked.yaml`
- Previously allowed GitHub GET after revocation: `DENY` (`DEFAULT_DENY_NO_NETWORK_RULES`)
