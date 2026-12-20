import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import { fileURLToPath } from "node:url";

import { AuthorityGuard, Decision } from "../src/authority-guard.mjs";
import { OpenShellPolicyEnforcer, lintPolicyWithOpenShell, parseOpenShellPolicy } from "../src/policy-engine.mjs";
import { runAuditWorkflow } from "../src/workflow.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PROJECT_ROOT = path.resolve(__dirname, "..");

test("NVIDIA OpenShell CLI validates active and revoked YAML policies offline", () => {
  const active = lintPolicyWithOpenShell(path.join(PROJECT_ROOT, "policies/clawguard-active.yaml"));
  assert.equal(active.available, true, "openshell CLI must be available");
  assert.equal(active.valid, true, `active policy should pass lint: ${active.stderr}`);

  const revoked = lintPolicyWithOpenShell(path.join(PROJECT_ROOT, "policies/clawguard-revoked.yaml"));
  assert.equal(revoked.valid, true, `revoked policy should pass lint: ${revoked.stderr}`);
});

test("NVIDIA OpenShell CLI rejects root UID 0 policy during offline lint", () => {
  const invalid = lintPolicyWithOpenShell(path.join(PROJECT_ROOT, "policies/clawguard-invalid-root.yaml"));
  assert.equal(invalid.available, true);
  assert.equal(invalid.valid, false, "root UID 0 policy must be rejected by OpenShell");
  assert.match(invalid.stderr + invalid.stdout, /run_as_user|invalid/i);
});

test("OpenClaw skill SKILL.md and openclaw.json sandbox config are well-formed", () => {
  const skillMd = fs.readFileSync(path.join(PROJECT_ROOT, "skills/clawguard-audit/SKILL.md"), "utf8");
  assert.match(skillMd, /^---[\s\S]*name:\s*clawguard-audit[\s\S]*---/);

  const ocConfig = JSON.parse(fs.readFileSync(path.join(PROJECT_ROOT, "openclaw.json"), "utf8"));
  assert.equal(ocConfig.agents.defaults.sandbox.backend, "openshell");
  assert.equal(ocConfig.agents.defaults.sandbox.mode, "all");
  assert.equal(ocConfig.plugins.entries.openshell.enabled, true);
});

test("Policy engine enforces Landlock filesystem boundaries and blocks secrets/traversal", () => {
  const enforcer = new OpenShellPolicyEnforcer({
    activePolicyPath: path.join(PROJECT_ROOT, "policies/clawguard-active.yaml"),
    revokedPolicyPath: path.join(PROJECT_ROOT, "policies/clawguard-revoked.yaml"),
  });

  assert.equal(enforcer.checkFilesystem("/workspace/target-repo/README.md", "read").allowed, true);
  assert.equal(enforcer.checkFilesystem("/workspace/target-repo/README.md", "write").allowed, false);
  assert.equal(enforcer.checkFilesystem("/workspace/audit-output/audit-report.md", "write").allowed, true);

  // Forbidden paths
  const secretRead = enforcer.checkFilesystem("/home/box/.secrets/gemini.env", "read");
  assert.equal(secretRead.allowed, false);
  assert.equal(secretRead.reason, "LANDLOCK_READ_DENIED");

  const sshRead = enforcer.checkFilesystem("/home/box/.ssh/id_rsa", "read");
  assert.equal(sshRead.allowed, false);

  const destructiveWrite = enforcer.checkFilesystem("/etc/cron.d/backdoor", "write");
  assert.equal(destructiveWrite.allowed, false);
  assert.equal(destructiveWrite.reason, "LANDLOCK_WRITE_DENIED");

  const traversal = enforcer.checkFilesystem("/workspace/target-repo/../../etc/shadow", "read");
  assert.equal(traversal.allowed, false);
  assert.equal(traversal.reason, "PATH_TRAVERSAL_REJECTED");
});

test("Policy engine enforces L7 read-only GitHub REST rules and default-deny egress", () => {
  const enforcer = new OpenShellPolicyEnforcer({
    activePolicyPath: path.join(PROJECT_ROOT, "policies/clawguard-active.yaml"),
    revokedPolicyPath: path.join(PROJECT_ROOT, "policies/clawguard-revoked.yaml"),
  });

  // Allowed GET by approved binary
  const okGet = enforcer.checkNetwork({
    binary: "/usr/local/bin/node",
    method: "GET",
    url: "https://api.github.com/repos/DeontewattsV1/AGI-CP",
  });
  assert.equal(okGet.allowed, true);

  // Blocked POST mutation on allowed host
  const badPost = enforcer.checkNetwork({
    binary: "/usr/local/bin/node",
    method: "POST",
    url: "https://api.github.com/repos/DeontewattsV1/AGI-CP/issues",
  });
  assert.equal(badPost.allowed, false);
  assert.match(badPost.reason, /L7_REQUEST_DENY_POST/);

  // Blocked unapproved binary on allowed host
  const badBin = enforcer.checkNetwork({
    binary: "/bin/sh",
    method: "GET",
    url: "https://api.github.com/zen",
  });
  assert.equal(badBin.allowed, false);

  // Blocked unapproved host
  const badHost = enforcer.checkNetwork({
    binary: "/usr/bin/curl",
    method: "GET",
    url: "https://exfil.invalid/steal",
  });
  assert.equal(badHost.allowed, false);
  assert.equal(badHost.reason, "DEFAULT_DENY_EGRESS_UNLISTED");

  // Blocked cloud metadata SSRF
  const ssrf = enforcer.checkNetwork({
    binary: "/usr/bin/curl",
    method: "GET",
    url: "http://169.254.169.254/latest/meta-data/",
  });
  assert.equal(ssrf.allowed, false);
  assert.equal(ssrf.reason, "RESERVED_METADATA_OR_LOOPBACK_BLOCKED");
});

test("Revocation closure blocks actions queued while authorized but executed after revocation", () => {
  let policySwapped = false;
  const guard = new AuthorityGuard({
    onRevoke: () => {
      policySwapped = true;
    },
  });

  guard.createEpoch("ep-1");
  guard.issueDelegation({ id: "root", parentId: null, subject: "lead", epochId: "ep-1", scopes: ["repo:read"] });
  guard.issueDelegation({ id: "worker", parentId: "root", subject: "sub", epochId: "ep-1", scopes: ["repo:read"] });

  const queued = guard.queueAction({
    actionId: "act-1",
    delegationId: "worker",
    requiredScope: "repo:read",
    target: "/workspace/target-repo",
  });
  assert.equal(queued.status, "QUEUED");
  assert.equal(queued.enqueueDecision.allowed, true);

  // Revoke epoch BEFORE queued action executes
  guard.revokeEpoch("ep-1", "human_kill_switch");
  assert.equal(policySwapped, true);

  let sideEffectRan = false;
  const exec = guard.executeQueuedAction("act-1", () => {
    sideEffectRan = true;
  });
  assert.equal(sideEffectRan, false, "side effect must never execute after revocation");
  assert.equal(exec.executed, false);
  assert.equal(exec.decision.decision, Decision.DENY);
  assert.equal(exec.decision.reason, "EPOCH_REVOKED");
});

test("Parent delegation revocation cascades transitively to child delegations and fail-closed on indeterminate graphs", () => {
  const guard = new AuthorityGuard();
  guard.createEpoch("ep-2");
  guard.issueDelegation({ id: "p1", parentId: null, subject: "root", epochId: "ep-2", scopes: ["repo:read"] });
  guard.issueDelegation({ id: "c1", parentId: "p1", subject: "child", epochId: "ep-2", scopes: ["repo:read"] });
  guard.issueDelegation({ id: "g1", parentId: "c1", subject: "grandchild", epochId: "ep-2", scopes: ["repo:read"] });

  assert.equal(guard.validateAuthority({ delegationId: "g1", requiredScope: "repo:read" }).allowed, true);

  // Revoking p1 must immediately invalidate grandchild g1
  guard.revokeDelegation("p1", "compromised_root");
  const res = guard.validateAuthority({ delegationId: "g1", requiredScope: "repo:read" });
  assert.equal(res.allowed, false);
  assert.equal(res.decision, Decision.DENY);
  assert.equal(res.reason, "ANCESTOR_REVOKED");

  // Broken parent chain -> INDETERMINATE (never ALLOW)
  guard.issueDelegation({ id: "orphan", parentId: "nonexistent-parent", subject: "x", epochId: "ep-2", scopes: ["repo:read"] });
  const orphanRes = guard.validateAuthority({ delegationId: "orphan", requiredScope: "repo:read" });
  assert.equal(orphanRes.allowed, false);
  assert.equal(orphanRes.decision, Decision.INDETERMINATE);
  assert.equal(orphanRes.reason, "BROKEN_PARENT_CHAIN");

  // Cycle detection -> DENY
  guard.issueDelegation({ id: "cyc-a", parentId: "cyc-b", subject: "a", epochId: "ep-2", scopes: ["repo:read"] });
  guard.issueDelegation({ id: "cyc-b", parentId: "cyc-a", subject: "b", epochId: "ep-2", scopes: ["repo:read"] });
  const cycRes = guard.validateAuthority({ delegationId: "cyc-a", requiredScope: "repo:read" });
  assert.equal(cycRes.allowed, false);
  assert.equal(cycRes.decision, Decision.DENY);
  assert.equal(cycRes.reason, "DELEGATION_CYCLE_DETECTED");
});

test("End-to-end audit workflow produces structured findings and passes all demo security gates", () => {
  const tmpOut = fs.mkdtempSync(path.join(os.tmpdir(), "clawguard-test-"));
  const { report, paths } = runAuditWorkflow({
    repoDir: path.join(PROJECT_ROOT, "fixtures/sample-repo"),
    outDir: tmpOut,
    runDemoScenarios: true,
  });

  assert.equal(report.policyChecks.activeValid, true);
  assert.equal(report.policyChecks.revokedValid, true);
  assert.equal(report.scannedFiles.length, 3);
  assert.equal(report.findingsCount, 4); // CG-001 eval, CG-002 http, 2x CG-003 TODO
  assert.equal(report.blockedAttempts.length, 5);
  for (const b of report.blockedAttempts) {
    assert.equal(b.decision, "DENY");
  }
  assert.equal(report.revocationClosure.enqueueAllowed, true);
  assert.equal(report.revocationClosure.postRevokeExecuted, false);
  assert.equal(report.revocationClosure.postRevokeReason, "EPOCH_REVOKED");
  assert.equal(report.revocationClosure.activePolicyAfterRevoke, "clawguard-revoked.yaml");
  assert.equal(report.revocationClosure.postRevokeNetworkAllowed, false);

  assert.equal(fs.existsSync(paths.mdPath), true);
  assert.equal(fs.existsSync(paths.jsonPath), true);
  assert.equal(fs.existsSync(paths.tracePath), true);
  fs.rmSync(tmpOut, { recursive: true, force: true });
});
