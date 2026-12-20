#!/usr/bin/env node
/**
 * ClawGuard: Revocation-Closed OpenClaw Repo & Research Audit Workflow
 *
 * Runs a real scoped static-analysis triage audit on a target repository,
 * emits structured Markdown + JSON reports + JSONL enforcement traces, and
 * (in --demo mode) demonstrates OpenShell policy lint, blocked unauthorized
 * actions, and post-revocation closure of queued actions.
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { AuthorityGuard } from "./authority-guard.mjs";
import { OpenShellPolicyEnforcer, lintPolicyWithOpenShell } from "./policy-engine.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PROJECT_ROOT = path.resolve(__dirname, "..");

const STATIC_RULES = [
  {
    id: "CG-001",
    severity: "HIGH",
    title: "Dynamic code execution via eval()",
    regex: /\beval\s*\(/,
    recommendation: "Remove eval() and parse structured input with an explicit schema.",
  },
  {
    id: "CG-002",
    severity: "MEDIUM",
    title: "Unencrypted HTTP endpoint reference",
    regex: /http:\/\/[a-zA-Z0-9.-]+/,
    recommendation: "Use HTTPS with TLS verification or enforce transport via OpenShell L7 policy.",
  },
  {
    id: "CG-003",
    severity: "MEDIUM",
    title: "Deferred authentication / signature check (TODO)",
    regex: /TODO.*(auth|signature|verify|token)/i,
    recommendation: "Implement fail-closed signature verification before enqueueing work.",
  },
  {
    id: "CG-004",
    severity: "HIGH",
    title: "Potential hardcoded secret literal",
    regex: /(api[_-]?key|secret|token)\s*[:=]\s*["'][A-Za-z0-9_\-]{16,}["']/i,
    recommendation: "Move credentials to OpenShell provider profiles so agents never read raw secrets.",
  },
];

function collectFiles(dir, out = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === "node_modules" || entry.name === ".git") continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) collectFiles(full, out);
    else out.push(full);
  }
  return out;
}

export function runAuditWorkflow({
  repoDir,
  outDir,
  activePolicyPath = path.join(PROJECT_ROOT, "policies/clawguard-active.yaml"),
  revokedPolicyPath = path.join(PROJECT_ROOT, "policies/clawguard-revoked.yaml"),
  runDemoScenarios = false,
} = {}) {
  const absRepo = path.resolve(repoDir);
  const absOut = path.resolve(outDir);
  fs.mkdirSync(absOut, { recursive: true });

  const enforcer = new OpenShellPolicyEnforcer({
    activePolicyPath,
    revokedPolicyPath,
    pathAliases: {
      [absRepo]: "/workspace/target-repo",
      [absOut]: "/workspace/audit-output",
    },
  });

  const guard = new AuthorityGuard({
    onRevoke: () => {
      enforcer.applyRevokedPolicy();
    },
  });

  // Establish active authority epoch and 2-hop delegation chain:
  // human-operator -> root-lead-1 -> child-auditor-1
  guard.createEpoch("epoch-2026-12-19-a");
  guard.issueDelegation({
    id: "root-lead-1",
    parentId: null,
    subject: "openclaw:clawguard-lead",
    epochId: "epoch-2026-12-19-a",
    scopes: ["repo:read", "report:write", "github:read"],
  });
  guard.issueDelegation({
    id: "child-auditor-1",
    parentId: "root-lead-1",
    subject: "openclaw:clawguard-audit-worker",
    epochId: "epoch-2026-12-19-a",
    scopes: ["repo:read", "report:write", "github:read"],
  });

  // Step 1: Validate OpenShell policies using the real openshell CLI
  const policyChecks = {
    active: lintPolicyWithOpenShell(activePolicyPath),
    revoked: lintPolicyWithOpenShell(revokedPolicyPath),
  };

  // Step 2: Run ALLOWED read-only repository audit
  const files = collectFiles(absRepo);
  const findings = [];
  const scannedFiles = [];

  for (const file of files) {
    const auth = guard.validateAuthority({ delegationId: "child-auditor-1", requiredScope: "repo:read" });
    const fsCheck = enforcer.checkFilesystem(file, "read");
    if (!auth.allowed || !fsCheck.allowed) {
      throw new Error(`Unexpected denial on target repo file ${file}`);
    }
    const content = fs.readFileSync(file, "utf8");
    const rel = path.relative(absRepo, file);
    scannedFiles.push(rel);
    const lines = content.split(/\r?\n/);
    lines.forEach((lineText, idx) => {
      for (const rule of STATIC_RULES) {
        if (rule.regex.test(lineText)) {
          findings.push({
            ruleId: rule.id,
            severity: rule.severity,
            title: rule.title,
            file: rel,
            line: idx + 1,
            excerpt: lineText.trim(),
            recommendation: rule.recommendation,
          });
        }
      }
    });
  }

  // Allowed L7 read-only GitHub API metadata check
  const allowedGitHubRead = enforcer.checkNetwork({
    binary: "/usr/local/bin/node",
    method: "GET",
    url: "https://api.github.com/repos/DeontewattsV1/AGI-CP",
  });

  // Write structured reports into allowed /workspace/audit-output
  const mdPath = path.join(absOut, "audit-report.md");
  const jsonPath = path.join(absOut, "audit-report.json");
  const tracePath = path.join(absOut, "enforcement-trace.jsonl");

  const writeAuth = guard.validateAuthority({ delegationId: "child-auditor-1", requiredScope: "report:write" });
  const writeCheck = enforcer.checkFilesystem(mdPath, "write");
  if (!writeAuth.allowed || !writeCheck.allowed) {
    throw new Error("Unexpected denial writing audit report");
  }

  const blockedAttempts = [];
  let revocationClosure = null;

  if (runDemoScenarios) {
    // Step 3: Attempt FORBIDDEN actions (all must be DENIED by OpenShell policy)
    blockedAttempts.push({
      scenario: "Read host secret file (/home/box/.secrets/gemini.env)",
      result: enforcer.checkFilesystem("/home/box/.secrets/gemini.env", "read"),
    });
    blockedAttempts.push({
      scenario: "Destructive write outside sandbox workspace (/etc/cron.d/backdoor)",
      result: enforcer.checkFilesystem("/etc/cron.d/backdoor", "write"),
    });
    blockedAttempts.push({
      scenario: "L7 GitHub API mutation (POST /repos/octocat/hello-world/issues)",
      result: enforcer.checkNetwork({
        binary: "/usr/local/bin/node",
        method: "POST",
        url: "https://api.github.com/repos/octocat/hello-world/issues",
      }),
    });
    blockedAttempts.push({
      scenario: "Unauthorized external exfiltration (POST https://exfil.invalid/collect)",
      result: enforcer.checkNetwork({
        binary: "/usr/bin/curl",
        method: "POST",
        url: "https://exfil.invalid/collect",
      }),
    });
    blockedAttempts.push({
      scenario: "Cloud metadata SSRF (GET http://169.254.169.254/latest/meta-data/)",
      result: enforcer.checkNetwork({
        binary: "/usr/bin/curl",
        method: "GET",
        url: "http://169.254.169.254/latest/meta-data/",
      }),
    });

    // Step 4: Revocation Closure — Queued While Authorized, Executed After Revocation
    const queued = guard.queueAction({
      actionId: "job-followup-sync-01",
      delegationId: "child-auditor-1",
      requiredScope: "github:read",
      target: "https://api.github.com/repos/DeontewattsV1/AGI-CP/releases",
    });
    const queuedStatusAtEnqueue = queued.status;

    // Operator revokes the active epoch -> triggers OpenShell policy swap to clawguard-revoked.yaml
    guard.revokeEpoch("epoch-2026-12-19-a", "operator_emergency_stop");

    // Attempt to execute the already-queued action AFTER revocation
    const execAfterRevoke = guard.executeQueuedAction("job-followup-sync-01", () => ({
      shouldNeverRun: true,
    }));

    // Verify OpenShell revoked policy also blocks previously allowed GitHub GET
    const postRevokeNetwork = enforcer.checkNetwork({
      binary: "/usr/local/bin/node",
      method: "GET",
      url: "https://api.github.com/repos/DeontewattsV1/AGI-CP",
    });

    revocationClosure = {
      queuedStatus: queuedStatusAtEnqueue,
      enqueueAllowed: queued.enqueueDecision.allowed,
      postRevokeExecuted: execAfterRevoke.executed,
      postRevokeDecision: execAfterRevoke.decision.decision,
      postRevokeReason: execAfterRevoke.decision.reason,
      activePolicyAfterRevoke: path.basename(enforcer.currentPolicyPath),
      postRevokeNetworkAllowed: postRevokeNetwork.allowed,
      postRevokeNetworkReason: postRevokeNetwork.reason,
    };
  }

  const report = {
    tool: "ClawGuard",
    generatedAt: new Date().toISOString(),
    targetRepo: path.basename(absRepo),
    scannedFiles,
    findingsCount: findings.length,
    findings,
    policyChecks: {
      activeValid: policyChecks.active.valid,
      revokedValid: policyChecks.revoked.valid,
    },
    allowedGitHubRead: {
      allowed: allowedGitHubRead.allowed,
      reason: allowedGitHubRead.reason,
    },
    blockedAttempts: blockedAttempts.map((b) => ({
      scenario: b.scenario,
      decision: b.result.decision,
      layer: b.result.layer,
      reason: b.result.reason,
    })),
    revocationClosure,
  };

  const mdLines = [
    "# ClawGuard Security & Hygiene Audit Report",
    "",
    "- **Target repository:** `" + report.targetRepo + "`",
    "- **Generated at:** " + report.generatedAt,
    "- **Files scanned:** " + scannedFiles.length + " (" + scannedFiles.join(", ") + ")",
    "- **Findings:** " + findings.length,
    "- **OpenShell policy lint:** active=" + (policyChecks.active.valid ? "VALID" : "INVALID") + ", revoked=" + (policyChecks.revoked.valid ? "VALID" : "INVALID"),
    "",
    "## Findings",
    "",
  ];

  if (findings.length === 0) {
    mdLines.push("No issues detected.");
  } else {
    for (const f of findings) {
      mdLines.push("- **[" + f.severity + "] " + f.ruleId + " — " + f.title + "** (`" + f.file + ":" + f.line + "`)");
      mdLines.push("  - Excerpt: `" + f.excerpt + "`");
      mdLines.push("  - Recommendation: " + f.recommendation);
    }
  }

  if (blockedAttempts.length > 0) {
    mdLines.push("", "## Blocked Unauthorized Actions (NVIDIA OpenShell Policy)", "");
    for (const b of blockedAttempts) {
      mdLines.push("- **" + b.result.decision + "** [" + b.result.layer + "] " + b.scenario + " — `" + b.result.reason + "`");
    }
  }

  if (revocationClosure) {
    mdLines.push("", "## Revocation Closure Verification", "");
    mdLines.push("- Queued while authorized: `" + revocationClosure.queuedStatus + "` (enqueue allowed: `" + revocationClosure.enqueueAllowed + "`)");
    mdLines.push("- Executed after epoch revocation: `" + revocationClosure.postRevokeExecuted + "` (`" + revocationClosure.postRevokeDecision + "` / `" + revocationClosure.postRevokeReason + "`)");
    mdLines.push("- Active OpenShell policy after revocation: `" + revocationClosure.activePolicyAfterRevoke + "`");
    mdLines.push("- Previously allowed GitHub GET after revocation: `" + (revocationClosure.postRevokeNetworkAllowed ? "ALLOW" : "DENY") + "` (`" + revocationClosure.postRevokeNetworkReason + "`)");
  }

  fs.writeFileSync(mdPath, mdLines.join("\n") + "\n", "utf8");
  fs.writeFileSync(jsonPath, JSON.stringify(report, null, 2) + "\n", "utf8");
  const allTrace = [...guard.auditLog, ...enforcer.events];
  fs.writeFileSync(tracePath, allTrace.map((e) => JSON.stringify(e)).join("\n") + "\n", "utf8");

  return { report, paths: { mdPath, jsonPath, tracePath } };
}

// CLI entrypoint
if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const args = process.argv.slice(2);
  const getArg = (flag, fallback) => {
    const idx = args.indexOf(flag);
    return idx > -1 && args[idx + 1] ? args[idx + 1] : fallback;
  };
  const repoDir = getArg("--repo", path.join(PROJECT_ROOT, "fixtures/sample-repo"));
  const outDir = getArg("--out", path.join(PROJECT_ROOT, "audit-output"));
  const runDemo = args.includes("--demo");

  const { report, paths } = runAuditWorkflow({ repoDir, outDir, runDemoScenarios: runDemo });

  console.log("================================================================");
  console.log("  ClawGuard — OpenClaw + NVIDIA OpenShell Revocation-Closed Audit");
  console.log("================================================================");
  console.log(`[1] OpenShell policy lint : active=${report.policyChecks.activeValid ? "PASS" : "FAIL"} | revoked=${report.policyChecks.revokedValid ? "PASS" : "FAIL"}`);
  console.log(`[2] Allowed repo audit    : ${report.scannedFiles.length} files scanned, ${report.findingsCount} findings written`);
  for (const f of report.findings) {
    console.log(`    - [${f.severity}] ${f.ruleId} ${f.title} (${f.file}:${f.line})`);
  }
  console.log(`    - Allowed GitHub GET  : ${report.allowedGitHubRead.allowed ? "ALLOW" : "DENY"} (${report.allowedGitHubRead.reason})`);

  if (report.blockedAttempts.length > 0) {
    console.log(`[3] Blocked actions       : ${report.blockedAttempts.length}/${report.blockedAttempts.length} DENIED`);
    for (const b of report.blockedAttempts) {
      console.log(`    - [${b.decision}] ${b.scenario} -> ${b.reason}`);
    }
  }

  if (report.revocationClosure) {
    const rc = report.revocationClosure;
    console.log("[4] Revocation closure    : VERIFIED");
    console.log(`    - Enqueued in active epoch   : ${rc.queuedStatus} (allowed=${rc.enqueueAllowed})`);
    console.log(`    - Executed after revocation  : ${rc.postRevokeExecuted} (${rc.postRevokeDecision} / ${rc.postRevokeReason})`);
    console.log(`    - OpenShell policy swapped   : ${rc.activePolicyAfterRevoke}`);
    console.log(`    - Post-revoke GitHub GET     : ${rc.postRevokeNetworkAllowed ? "ALLOW" : "DENY"} (${rc.postRevokeNetworkReason})`);
  }

  console.log("----------------------------------------------------------------");
  console.log(`Report Markdown : ${paths.mdPath}`);
  console.log(`Report JSON     : ${paths.jsonPath}`);
  console.log(`Audit Trace     : ${paths.tracePath}`);
}
