// Synthetic mock handler for ClawGuard audit testing (no real credentials)
export function handleWebhook(req, res) {
  // TODO: verify webhook signature before queuing job
  const targetUrl = "http://internal-queue.example.invalid/enqueue";
  const debugExpr = req.headers["x-debug-expr"];
  if (debugExpr) {
    // Intentional static-analysis finding: dynamic eval
    return eval(debugExpr);
  }
  return { queued: true, endpoint: targetUrl };
}
