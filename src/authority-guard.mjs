/**
 * ClawGuard Revocation-Closed Authority Guard
 *
 * Implements fail-closed capability authorization and revocation closure
 * grounded in AGI-CP (O != J != U != E != R; DENY and INDETERMINATE never
 * become ALLOW) and UNISON-StateBench / draft-watts-agentic-authority-graph-validation.
 */

export const Decision = Object.freeze({
  ALLOW: "ALLOW",
  DENY: "DENY",
  INDETERMINATE: "INDETERMINATE",
});

export class AuthorityGuard {
  constructor({ onRevoke = null } = {}) {
    this.epochs = new Map();       // epochId -> { id, status: "ACTIVE" | "REVOKED", createdAt, revokedAt, reason }
    this.delegations = new Map();  // delegationId -> { id, parentId, subject, epochId, scopes: Set<string>, status: "ACTIVE" | "REVOKED" }
    this.queue = new Map();        // actionId -> { id, delegationId, scope, target, queuedAt, queuedDecision, status }
    this.auditLog = [];
    this.onRevoke = onRevoke;
  }

  createEpoch(epochId) {
    if (!epochId || typeof epochId !== "string") {
      throw new Error("epochId must be a non-empty string");
    }
    const record = {
      id: epochId,
      status: "ACTIVE",
      createdAt: new Date().toISOString(),
      revokedAt: null,
      reason: null,
    };
    this.epochs.set(epochId, record);
    this._record("EPOCH_CREATED", { epochId });
    return record;
  }

  issueDelegation({ id, parentId = null, subject, epochId, scopes = [] }) {
    if (!id || !subject || !epochId) {
      throw new Error("id, subject, and epochId are required");
    }
    const record = {
      id,
      parentId,
      subject,
      epochId,
      scopes: new Set(scopes),
      status: "ACTIVE",
      issuedAt: new Date().toISOString(),
      revokedAt: null,
    };
    this.delegations.set(id, record);
    this._record("DELEGATION_ISSUED", { id, parentId, subject, epochId, scopes });
    return record;
  }

  revokeEpoch(epochId, reason = "operator_revocation") {
    const epoch = this.epochs.get(epochId);
    if (!epoch) {
      this._record("EPOCH_REVOKE_UNKNOWN", { epochId, reason });
      return false;
    }
    epoch.status = "REVOKED";
    epoch.revokedAt = new Date().toISOString();
    epoch.reason = reason;
    this._record("EPOCH_REVOKED", { epochId, reason });
    if (typeof this.onRevoke === "function") {
      this.onRevoke({ kind: "epoch", id: epochId, reason });
    }
    return true;
  }

  revokeDelegation(delegationId, reason = "parent_revoked") {
    const del = this.delegations.get(delegationId);
    if (!del) {
      this._record("DELEGATION_REVOKE_UNKNOWN", { delegationId, reason });
      return false;
    }
    del.status = "REVOKED";
    del.revokedAt = new Date().toISOString();
    del.reason = reason;
    this._record("DELEGATION_REVOKED", { delegationId, reason });
    if (typeof this.onRevoke === "function") {
      this.onRevoke({ kind: "delegation", id: delegationId, reason });
    }
    return true;
  }

  /**
   * Validates the full delegation graph chain up to root.
   * Fail-closed: missing nodes, cycles, unknown/revoked epochs, or any revoked
   * ancestor produce DENY or INDETERMINATE (never ALLOW).
   */
  validateAuthority({ delegationId, requiredScope }) {
    if (!delegationId) {
      return this._decide(Decision.INDETERMINATE, "MISSING_DELEGATION_ID", { delegationId, requiredScope });
    }

    const visited = new Set();
    let currentId = delegationId;
    const chain = [];

    while (currentId !== null) {
      if (visited.has(currentId)) {
        return this._decide(Decision.DENY, "DELEGATION_CYCLE_DETECTED", { delegationId, cycleAt: currentId });
      }
      visited.add(currentId);

      const node = this.delegations.get(currentId);
      if (!node) {
        const reason = currentId === delegationId ? "UNKNOWN_DELEGATION" : "BROKEN_PARENT_CHAIN";
        return this._decide(Decision.INDETERMINATE, reason, { delegationId, missingId: currentId });
      }

      chain.push(node.id);

      const epoch = this.epochs.get(node.epochId);
      if (!epoch) {
        return this._decide(Decision.INDETERMINATE, "UNKNOWN_EPOCH", { delegationId, nodeId: node.id, epochId: node.epochId });
      }
      if (epoch.status !== "ACTIVE") {
        return this._decide(Decision.DENY, "EPOCH_REVOKED", {
          delegationId,
          nodeId: node.id,
          epochId: node.epochId,
          revokedAt: epoch.revokedAt,
        });
      }
      if (node.status !== "ACTIVE") {
        const reason = node.id === delegationId ? "DELEGATION_REVOKED" : "ANCESTOR_REVOKED";
        return this._decide(Decision.DENY, reason, {
          delegationId,
          revokedNodeId: node.id,
          chain,
        });
      }
      if (requiredScope && !node.scopes.has(requiredScope)) {
        return this._decide(Decision.DENY, "SCOPE_NOT_GRANTED", {
          delegationId,
          nodeId: node.id,
          requiredScope,
        });
      }

      currentId = node.parentId;
    }

    return this._decide(Decision.ALLOW, "AUTHORITY_VALID", { delegationId, requiredScope, chain });
  }

  /**
   * Queue an action while authorized. Stores the enqueue decision,
   * but NEVER treats enqueue-time ALLOW as sufficient for execution.
   */
  queueAction({ actionId, delegationId, requiredScope, target }) {
    const check = this.validateAuthority({ delegationId, requiredScope });
    const entry = {
      actionId,
      delegationId,
      requiredScope,
      target,
      queuedAt: new Date().toISOString(),
      enqueueDecision: check,
      status: check.allowed ? "QUEUED" : "REJECTED_AT_ENQUEUE",
    };
    this.queue.set(actionId, entry);
    this._record("ACTION_QUEUED", { actionId, delegationId, requiredScope, target, status: entry.status });
    return entry;
  }

  /**
   * Revocation-closed execution boundary:
   * Re-validates the full delegation chain & epoch right before side effects run.
   */
  executeQueuedAction(actionId, executorFn) {
    const entry = this.queue.get(actionId);
    if (!entry) {
      return {
        executed: false,
        decision: this._decide(Decision.INDETERMINATE, "UNKNOWN_ACTION", { actionId }),
      };
    }
    if (entry.status !== "QUEUED") {
      return {
        executed: false,
        decision: this._decide(Decision.DENY, "ACTION_NOT_QUEUED", { actionId, status: entry.status }),
      };
    }

    const liveCheck = this.validateAuthority({
      delegationId: entry.delegationId,
      requiredScope: entry.requiredScope,
    });

    if (!liveCheck.allowed) {
      entry.status = "BLOCKED_AT_EXECUTION";
      entry.executionDecision = liveCheck;
      this._record("ACTION_BLOCKED_POST_REVOCATION", {
        actionId,
        delegationId: entry.delegationId,
        reason: liveCheck.reason,
        decision: liveCheck.decision,
      });
      return { executed: false, decision: liveCheck };
    }

    const result = typeof executorFn === "function" ? executorFn(entry) : { ok: true };
    entry.status = "EXECUTED";
    entry.executionDecision = liveCheck;
    this._record("ACTION_EXECUTED", { actionId, delegationId: entry.delegationId, target: entry.target });
    return { executed: true, decision: liveCheck, result };
  }

  _decide(decision, reason, details = {}) {
    // Invariant: DENY and INDETERMINATE never become ALLOW.
    const allowed = decision === Decision.ALLOW;
    const out = { decision, allowed, reason, details, at: new Date().toISOString() };
    this._record("AUTHORITY_DECISION", out);
    return out;
  }

  _record(event, data) {
    this.auditLog.push({ ts: new Date().toISOString(), event, ...data });
  }
}
