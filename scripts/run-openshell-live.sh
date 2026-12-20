#!/usr/bin/env bash
# ClawGuard Live NVIDIA OpenShell Sandbox Walkthrough
# Requires: Linux/macOS/WSL2 host with Docker or Podman + openshell CLI + active local gateway.
set -euo pipefail

SANDBOX_NAME="${1:-clawguard-demo}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

echo "=== [1/6] Offline lint of active and revoked OpenShell policies ==="
openshell policy lint "${ROOT_DIR}/policies/clawguard-active.yaml"
openshell policy lint "${ROOT_DIR}/policies/clawguard-revoked.yaml"

echo "=== [2/6] Create OpenShell sandbox with active read-only research policy ==="
openshell sandbox create \
  --name "${SANDBOX_NAME}" \
  --policy "${ROOT_DIR}/policies/clawguard-active.yaml" \
  --no-auto-providers

echo "=== [3/6] Verify ALLOWED L7 read-only GitHub API GET ==="
openshell sandbox exec "${SANDBOX_NAME}" -- curl -fsS https://api.github.com/zen
echo ""

echo "=== [4/6] Verify BLOCKED L7 GitHub POST mutation (expect HTTP 403 policy_denied) ==="
openshell sandbox exec "${SANDBOX_NAME}" -- \
  curl -sS -i -X POST https://api.github.com/repos/octocat/hello-world/issues \
  -H "Content-Type: application/json" -d '{"title":"should-be-blocked"}' || true

echo "=== [5/6] Trigger Epoch Revocation -> hot-swap to clawguard-revoked.yaml (zero egress) ==="
openshell policy set "${SANDBOX_NAME}" --policy "${ROOT_DIR}/policies/clawguard-revoked.yaml" --wait

echo "=== Verify previously allowed GitHub GET is now BLOCKED ==="
openshell sandbox exec "${SANDBOX_NAME}" -- curl -sS -i https://api.github.com/zen || true

echo "=== [6/6] Inspect OpenShell OCSF deny logs & clean up ==="
openshell logs "${SANDBOX_NAME}" --since 5m --source sandbox || true
openshell sandbox delete "${SANDBOX_NAME}"
