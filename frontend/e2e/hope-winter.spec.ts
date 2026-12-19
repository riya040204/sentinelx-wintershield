import { expect, test, type APIRequestContext } from "@playwright/test";

const API = "http://127.0.0.1:8000";
const INCIDENT = "HOPEWINTER-001";

async function apiGet(request: APIRequestContext, path: string): Promise<any> {
  const response = await request.get(`${API}${path}`);
  expect(response.ok(), `${path} -> ${response.status()}`).toBeTruthy();
  return response.json();
}

async function latestInvestigation(request: APIRequestContext): Promise<any> {
  const body = await apiGet(request, `/api/v1/incidents/${INCIDENT}/investigations/latest`);
  return body.investigation;
}

test("HopeWinter full local workflow in the browser", async ({ page, request }) => {
  // 1. Opening the frontend
  await page.goto("/");
  await expect(page.getByRole("heading", { name: "SENTINELX WinterShield" })).toBeVisible();
  await expect(page.getByTestId("nav-command")).toBeVisible();
  await expect(page.getByTestId("health-status")).toContainText(/ok|healthy|running/i);

  // 2. Creating/loading the demonstration incident
  await page.getByTestId("demo-init").click();
  await expect(page.getByTestId("demo-summary")).toBeVisible({ timeout: 60_000 });
  await expect(page.getByTestId("latest-status")).toContainText("completed");
  const demoInvestigation = await latestInvestigation(request);
  expect(demoInvestigation.status).toBe("completed");
  expect(demoInvestigation.report.severity).toBeTruthy();
  expect(demoInvestigation.specialist_results.cyber.findings.length).toBeGreaterThan(0);
  expect(demoInvestigation.specialist_results.financial.findings.length).toBeGreaterThan(0);
  expect(demoInvestigation.specialist_results.graph.findings.length).toBeGreaterThan(0);

  // 4-6. Agent findings and final Lead Investigator report
  await page.getByTestId("nav-investigation").click();
  await expect(page.getByTestId("lead-report")).toContainText("Risk:");
  await expect(page.getByTestId("agent-cyber")).toContainText("Cyber Threat Analyst");
  await expect(page.getByTestId("agent-financial")).toContainText("Financial Fraud Analyst");
  await expect(page.getByTestId("agent-graph")).toContainText("Graph Intelligence Analyst");
  await expect(page.getByTestId("investigation-status")).toContainText("completed");

  // 8. Interactive graph rendering with real nodes and edges
  await page.getByTestId("nav-graph").click();
  await expect(page.getByTestId("attack-graph")).toBeVisible();
  await expect.poll(async () => page.locator(".react-flow__edge").count()).toBeGreaterThan(0);
  await expect(page.getByTestId("graph-connections")).toContainText("shared_campaigns");

  // 7. Evidence inspection and audit trail
  await page.getByTestId("nav-evidence").click();
  const evidenceRow = page.locator('[data-testid^="evidence-row-"]').first();
  await expect(evidenceRow).toBeVisible();
  const evidenceId = (await evidenceRow.locator("td").first().innerText()).trim();
  await evidenceRow.getByRole("button", { name: "Inspect" }).click();
  await expect(page.getByTestId("evidence-detail")).toContainText(evidenceId);

  // 9. Simulated approval and rejection through the UI
  await page.getByTestId("nav-response").click();
  await page.getByTestId("analyst-actor").fill("analyst.e2e");
  const approveButton = page.locator('[data-testid^="approve-"]:not([disabled])').first();
  const approveTestId = await approveButton.getAttribute("data-testid");
  expect(approveTestId).toBeTruthy();
  const approvedActionId = approveTestId!.replace("approve-", "");
  await approveButton.click();
  await expect(page.getByTestId(`action-${approvedActionId}`)).toContainText("approved");

  const rejectButton = page.locator('[data-testid^="reject-"]:not([disabled])').first();
  const rejectTestId = await rejectButton.getAttribute("data-testid");
  expect(rejectTestId).toBeTruthy();
  const rejectedActionId = rejectTestId!.replace("reject-", "");
  await rejectButton.click();
  await expect(page.getByTestId(`action-${rejectedActionId}`)).toContainText("rejected");

  // 10. Audit trail includes investigation and response decisions
  await page.getByTestId("nav-evidence").click();
  const auditText = await page.getByTestId("audit-table").innerText();
  expect(auditText).toContain("investigation.completed");
  expect(auditText).toContain("response_action.approved");
  expect(auditText).toContain("response_action.rejected");

  // 11. New ingestion makes old actions stale and blocks approval
  const pendingBeforeStale = (await apiGet(request, `/api/v1/incidents/${INCIDENT}/response-actions`))
    .response_actions
    .filter((action: any) => action.status === "pending");
  expect(pendingBeforeStale.length).toBeGreaterThan(0);
  const staleActionId = pendingBeforeStale[0].action_id;

  const staleIngest = await request.post(`${API}/api/v1/incidents/${INCIDENT}/events`, {
    data: {
      source: "e2e-stale",
      auto_investigate: false,
      events: [{
        event_id: "E2E-STALE-1",
        incident_id: INCIDENT,
        event_type: "cloud_access",
        timestamp: "2026-12-18T10:30:00Z",
        user_id: "ORG-104",
        ip_address: "198.51.100.10",
        cloud_resource_id: "arn:aws:iam::123456789012:user/backup",
        synthetic: true,
        metadata: { eventName: "CreateAccessKey" },
      }],
    },
  });
  expect(staleIngest.ok()).toBeTruthy();

  await page.reload();
  await expect(page.getByTestId("global-stale-warning")).toBeVisible();
  await page.getByTestId("nav-response").click();
  await expect(page.getByTestId(`approve-${staleActionId}`)).toBeDisabled();
  await expect(page.getByTestId("response-stale-warning")).toBeVisible();
  const blockedApproval = await request.post(
    `${API}/api/v1/response-actions/${staleActionId}/approve`,
    { data: { actor: "analyst.e2e", reason: "should be blocked" } },
  );
  expect(blockedApproval.status()).toBe(409);

  // 12. Reinvestigation processes the new source revision
  await page.getByTestId("nav-incidents").click();
  await page.getByTestId("investigate-run").click();
  await expect.poll(async () => (await latestInvestigation(request)).investigation_id)
    .not.toBe(demoInvestigation.investigation_id);
  await expect.poll(async () => (await latestInvestigation(request)).status).toBe("completed");
  const reinvestigated = await latestInvestigation(request);
  expect(reinvestigated.status).toBe("completed");
  expect(reinvestigated.is_stale).toBe(false);
  await page.reload();
  await expect(page.getByTestId("global-stale-warning")).toHaveCount(0);

  // 3. Submitting events and transactions through real forms triggers automation
  await page.getByTestId("nav-security").click();
  await page.getByTestId("event-id").fill("E2E-E1");
  await page.getByTestId("event-type").fill("login_failed");
  await page.getByTestId("event-timestamp").fill("2026-12-18T10:40:00Z");
  await page.getByTestId("event-user").fill("ORG-104");
  await page.getByTestId("event-device").fill("DEV-22");
  await page.getByTestId("event-ip").fill("198.51.100.10");
  await page.getByTestId("event-success").selectOption("false");
  await page.getByTestId("event-submit").click();
  await expect(page.getByTestId(`event-row-E2E-E1`)).toBeVisible();

  await page.getByTestId("nav-financial").click();
  await page.getByTestId("tx-id").fill("E2E-T1");
  await page.getByTestId("tx-type").selectOption("payout");
  await page.getByTestId("tx-amount").fill("75");
  await page.getByTestId("tx-currency").fill("USD");
  await page.getByTestId("tx-campaign").fill("HOPEWINTER-WINTER-RELIEF-2026");
  await page.getByTestId("tx-recipient").fill("WALLET-E2E");
  await page.getByTestId("tx-timestamp").fill("2026-12-18T10:45:00Z");
  await page.getByTestId("tx-status").selectOption("pending");
  await page.getByTestId("transaction-submit").click();
  await expect(page.getByTestId(`transaction-row-E2E-T1`)).toBeVisible();

  await expect.poll(async () => (await latestInvestigation(request)).investigation_id)
    .not.toBe(reinvestigated.investigation_id);
  const automated = await latestInvestigation(request);
  expect(automated.status).toBe("completed");

  await page.getByTestId("nav-evidence").click();
  const finalAudit = await page.getByTestId("audit-table").innerText();
  expect(finalAudit).toContain("events.ingested");
  expect(finalAudit).toContain("transactions.ingested");
  expect(finalAudit.match(/investigation.completed/g)!.length).toBeGreaterThan(1);
});

