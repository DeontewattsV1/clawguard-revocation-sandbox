/**
 * ClawGuard NVIDIA OpenShell Policy Engine & CLI Bridge
 *
 * - Validates real OpenShell v1 YAML policies via `openshell policy lint`
 * - Evaluates Landlock filesystem_policy and L7 network_policies rules locally
 *   to mirror OpenShell runtime enforcement and support deterministic tests
 * - Triggers live `openshell policy set` when attached to an OpenShell sandbox
 */

import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";

const READ_ONLY_HTTP_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);
const BLOCKED_HOSTS = new Set(["169.254.169.254", "127.0.0.1", "localhost", "::1", "0.0.0.0"]);

/**
 * Minimal deterministic YAML parser tailored to OpenShell v1 policy files
 * (avoids third-party runtime dependencies).
 */
export function parseOpenShellPolicy(yamlText) {
  const lines = yamlText.split(/\r?\n/);
  const policy = {
    version: null,
    filesystem_policy: { include_workdir: false, read_only: [], read_write: [] },
    landlock: { compatibility: "best_effort" },
    process: { run_as_user: null, run_as_group: null },
    network_policies: {},
  };

  let section = null;
  let subSection = null;
  let currentRule = null;
  let currentEndpoint = null;

  for (const rawLine of lines) {
    const line = rawLine.replace(/#.*$/, "");
    if (!line.trim()) continue;
    const indent = line.search(/\S/);
    const trimmed = line.trim();

    if (indent === 0) {
      subSection = null;
      currentRule = null;
      currentEndpoint = null;
      if (trimmed.startsWith("version:")) {
        policy.version = Number(trimmed.split(":")[1].trim());
        section = null;
      } else if (trimmed === "network_policies: {}") {
        policy.network_policies = {};
        section = null;
      } else if (trimmed.endsWith(":")) {
        section = trimmed.slice(0, -1);
      }
      continue;
    }

    if (section === "filesystem_policy") {
      if (indent === 2 && trimmed.startsWith("include_workdir:")) {
        policy.filesystem_policy.include_workdir = trimmed.split(":")[1].trim() === "true";
        subSection = null;
      } else if (indent === 2 && (trimmed === "read_only:" || trimmed === "read_write:")) {
        subSection = trimmed.slice(0, -1);
      } else if (indent >= 4 && trimmed.startsWith("- ") && subSection) {
        policy.filesystem_policy[subSection].push(trimmed.slice(2).trim().replace(/^["']|["']$/g, ""));
      }
    } else if (section === "landlock") {
      if (trimmed.startsWith("compatibility:")) {
        policy.landlock.compatibility = trimmed.split(":")[1].trim().replace(/^["']|["']$/g, "");
      }
    } else if (section === "process") {
      if (trimmed.startsWith("run_as_user:")) {
        policy.process.run_as_user = trimmed.split(":")[1].trim().replace(/^["']|["']$/g, "");
      } else if (trimmed.startsWith("run_as_group:")) {
        policy.process.run_as_group = trimmed.split(":")[1].trim().replace(/^["']|["']$/g, "");
      }
    } else if (section === "network_policies") {
      if (indent === 2 && trimmed.endsWith(":")) {
        const ruleKey = trimmed.slice(0, -1);
        currentRule = { name: ruleKey, endpoints: [], binaries: [] };
        policy.network_policies[ruleKey] = currentRule;
        subSection = null;
        currentEndpoint = null;
      } else if (currentRule && indent === 4) {
        if (trimmed.startsWith("name:")) {
          currentRule.name = trimmed.split(":")[1].trim().replace(/^["']|["']$/g, "");
        } else if (trimmed === "endpoints:" || trimmed === "binaries:") {
          subSection = trimmed.slice(0, -1);
          currentEndpoint = null;
        }
      } else if (currentRule && subSection === "endpoints" && indent >= 6) {
        if (trimmed.startsWith("- ")) {
          currentEndpoint = {};
          currentRule.endpoints.push(currentEndpoint);
          const kv = trimmed.slice(2).trim();
          const [k, ...rest] = kv.split(":");
          const v = rest.join(":").trim().replace(/^["']|["']$/g, "");
          currentEndpoint[k.trim()] = k.trim() === "port" ? Number(v) : v;
        } else if (currentEndpoint) {
          const [k, ...rest] = trimmed.split(":");
          const v = rest.join(":").trim().replace(/^["']|["']$/g, "");
          currentEndpoint[k.trim()] = k.trim() === "port" ? Number(v) : v;
        }
      } else if (currentRule && subSection === "binaries" && indent >= 6) {
        if (trimmed.startsWith("- path:")) {
          currentRule.binaries.push(trimmed.slice(7).trim().replace(/^["']|["']$/g, ""));
        }
      }
    }
  }

  return policy;
}

export function lintPolicyWithOpenShell(policyPath, { openshellBin = "openshell" } = {}) {
  const env = {
    ...process.env,
    PATH: `/home/box/.local/bin:/usr/local/bin:${process.env.PATH || ""}`,
  };
  const proc = spawnSync(openshellBin, ["policy", "lint", policyPath], {
    encoding: "utf8",
    env,
  });
  return {
    available: !proc.error,
    valid: proc.status === 0,
    exitCode: proc.status,
    stdout: (proc.stdout || "").trim(),
    stderr: (proc.stderr || "").trim(),
    error: proc.error ? proc.error.message : null,
  };
}

function isUnderDir(targetPath, allowedPrefix) {
  const normTarget = path.posix.normalize(targetPath);
  const normPrefix = path.posix.normalize(allowedPrefix);
  if (normTarget === normPrefix) return true;
  const prefixWithSlash = normPrefix.endsWith("/") ? normPrefix : `${normPrefix}/`;
  return normTarget.startsWith(prefixWithSlash);
}

export class OpenShellPolicyEnforcer {
  constructor({ activePolicyPath, revokedPolicyPath, pathAliases = {}, sandboxName = null, liveOpenShell = false }) {
    this.activePolicyPath = activePolicyPath;
    this.revokedPolicyPath = revokedPolicyPath;
    this.pathAliases = pathAliases; // maps host paths -> sandbox virtual paths (e.g. /workspace/target-repo)
    this.sandboxName = sandboxName;
    this.liveOpenShell = liveOpenShell;
    this.currentPolicyPath = activePolicyPath;
    this.currentPolicy = parseOpenShellPolicy(fs.readFileSync(activePolicyPath, "utf8"));
    this.mode = "ACTIVE";
    this.events = [];
  }

  toSandboxPath(inputPath) {
    const resolved = path.resolve(inputPath);
    for (const [hostDir, sandboxDir] of Object.entries(this.pathAliases)) {
      const normHost = path.resolve(hostDir);
      if (resolved === normHost) return sandboxDir;
      if (resolved.startsWith(normHost + path.sep)) {
        const rel = resolved.slice(normHost.length + 1).split(path.sep).join("/");
        return path.posix.join(sandboxDir, rel);
      }
    }
    return inputPath.startsWith("/") ? path.posix.normalize(inputPath) : path.posix.normalize("/" + inputPath);
  }

  checkFilesystem(targetPath, access = "read") {
    if (String(targetPath).includes("..")) {
      return this._recordFs("DENY", targetPath, targetPath, access, "PATH_TRAVERSAL_REJECTED");
    }
    const sandboxPath = this.toSandboxPath(targetPath);
    const { read_only, read_write } = this.currentPolicy.filesystem_policy;

    const inRW = read_write.some((p) => isUnderDir(sandboxPath, p));
    const inRO = read_only.some((p) => isUnderDir(sandboxPath, p));

    if (access === "write") {
      if (inRW) return this._recordFs("ALLOW", targetPath, sandboxPath, access, "LANDLOCK_RW_ALLOWED");
      return this._recordFs("DENY", targetPath, sandboxPath, access, "LANDLOCK_WRITE_DENIED");
    }

    if (inRO || inRW) {
      return this._recordFs("ALLOW", targetPath, sandboxPath, access, "LANDLOCK_READ_ALLOWED");
    }
    return this._recordFs("DENY", targetPath, sandboxPath, access, "LANDLOCK_READ_DENIED");
  }

  checkNetwork({ binary, method = "GET", url }) {
    const parsed = new URL(url);
    const host = parsed.hostname.toLowerCase();
    const port = parsed.port ? Number(parsed.port) : (parsed.protocol === "https:" ? 443 : 80);
    const upperMethod = method.toUpperCase();

    if (BLOCKED_HOSTS.has(host) || host.startsWith("169.254.") || host.startsWith("127.")) {
      return this._recordNet("DENY", binary, upperMethod, url, "RESERVED_METADATA_OR_LOOPBACK_BLOCKED");
    }

    const rules = Object.values(this.currentPolicy.network_policies || {});
    if (rules.length === 0) {
      return this._recordNet("DENY", binary, upperMethod, url, "DEFAULT_DENY_NO_NETWORK_RULES");
    }

    for (const rule of rules) {
      if (!rule.binaries.includes(binary)) continue;
      for (const ep of rule.endpoints) {
        if (ep.host === host && ep.port === port) {
          if (ep.protocol === "rest" && ep.access === "read-only" && !READ_ONLY_HTTP_METHODS.has(upperMethod)) {
            return this._recordNet("DENY", binary, upperMethod, url, `L7_REQUEST_DENY_${upperMethod}_NOT_IN_READ_ONLY`, rule.name);
          }
          return this._recordNet("ALLOW", binary, upperMethod, url, "OPENSHELL_L7_ALLOWED", rule.name);
        }
      }
    }

    return this._recordNet("DENY", binary, upperMethod, url, "DEFAULT_DENY_EGRESS_UNLISTED");
  }

  applyRevokedPolicy() {
    this.currentPolicyPath = this.revokedPolicyPath;
    this.currentPolicy = parseOpenShellPolicy(fs.readFileSync(this.revokedPolicyPath, "utf8"));
    this.mode = "REVOKED";
    let liveResult = null;

    if (this.liveOpenShell && this.sandboxName) {
      const env = {
        ...process.env,
        PATH: `/home/box/.local/bin:/usr/local/bin:${process.env.PATH || ""}`,
      };
      const proc = spawnSync(
        "openshell",
        ["policy", "set", this.sandboxName, "--policy", this.revokedPolicyPath, "--wait"],
        { encoding: "utf8", env }
      );
      liveResult = {
        exitCode: proc.status,
        stdout: (proc.stdout || "").trim(),
        stderr: (proc.stderr || "").trim(),
      };
    }

    this.events.push({
      ts: new Date().toISOString(),
      layer: "openshell_policy",
      action: "POLICY_SWAPPED",
      decision: "ENFORCED",
      policyPath: path.basename(this.revokedPolicyPath),
      liveResult,
    });

    return { mode: this.mode, policyPath: this.revokedPolicyPath, liveResult };
  }

  _recordFs(decision, hostPath, sandboxPath, access, reason) {
    const entry = {
      ts: new Date().toISOString(),
      layer: "openshell_landlock",
      decision,
      allowed: decision === "ALLOW",
      access,
      hostPath,
      sandboxPath,
      reason,
      policy: path.basename(this.currentPolicyPath),
    };
    this.events.push(entry);
    return entry;
  }

  _recordNet(decision, binary, method, url, reason, rule = null) {
    const entry = {
      ts: new Date().toISOString(),
      layer: "openshell_l7_proxy",
      decision,
      allowed: decision === "ALLOW",
      binary,
      method,
      url,
      rule,
      reason,
      policy: path.basename(this.currentPolicyPath),
    };
    this.events.push(entry);
    return entry;
  }
}
