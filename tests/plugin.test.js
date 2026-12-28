import assert from "node:assert/strict";
import { test } from "node:test";
import { createM365Plugin } from "../src/plugin.js";
import { createCollectContext, findSecretLeaks } from "../src/sdk.js";

const SECRET = "m365-test-client-secret-99999";

function makeMockFetch({ denySharePoint = false } = {}) {
  return async (url) => {
    const u = String(url);
    if (u.includes("/oauth2/v2.0/token")) {
      return new Response(JSON.stringify({ access_token: "tok-mock-123" }), { status: 200 });
    }
    if (u.includes("/organization")) {
      return new Response(JSON.stringify({ value: [{ id: "tid-1", displayName: "Acme Pvt Ltd" }] }), { status: 200 });
    }
    if (u.includes("/users?")) {
      return new Response(JSON.stringify({
        value: [
          { id: "u1", userType: "Member", accountEnabled: true, signInActivity: { lastSignInDateTime: new Date().toISOString() } },
          { id: "u2", userType: "Guest", accountEnabled: true },
        ],
      }), { status: 200 });
    }
    if (u.includes("/userRegistrationDetails")) {
      return new Response(JSON.stringify({
        value: [{ isAdmin: true, isMfaRegistered: true }],
      }), { status: 200 });
    }
    if (u.includes("/conditionalAccess/policies")) {
      return new Response(JSON.stringify({ value: [{ state: "enabled" }] }), { status: 200 });
    }
    if (u.includes("/admin/sharepoint/settings")) {
      return denySharePoint
        ? new Response("Forbidden", { status: 403 })
        : new Response(JSON.stringify({ sharingCapability: "existingExternalUserSharingOnly" }), { status: 200 });
    }
    if (u.includes("/auditLogs/directoryAudits")) {
      return new Response(JSON.stringify({ value: [{ id: "ev1" }, { id: "ev2" }] }), { status: 200 });
    }
    return new Response("Not found", { status: 404 });
  };
}

test("manifest has read-only Graph scopes and no secret defaults", () => {
  const m = createM365Plugin().manifest();
  assert.equal(m.id, "microsoft.m365");
  assert.ok(m.permissions.every((p) => p.read_only === true));
  assert.ok(m.config_schema.filter((f) => f.secret).every((f) => f.default === undefined));
});

test("collect emits complete M365 evidence without secret leaks", async () => {
  const plugin = createM365Plugin(makeMockFetch());
  const batch = await plugin.collect(createCollectContext({
    config: { tenant_id: "tid-1", client_id: "cid-1" },
    secrets: { client_secret: SECRET },
  }));
  assert.equal(batch.status, "complete");
  assert.equal(batch.records.length, 4);
  for (const rec of batch.records) {
    assert.match(rec.content_hash, /^[0-9a-f]{64}$/);
    assert.deepEqual(findSecretLeaks(rec, [SECRET, "tok-mock-123"]), []);
  }
  const idRec = batch.records.find((r) => r.evidence_type === "identity_config");
  assert.equal(idRec.normalized.mfa_enabled_for_admins, true);
});

test("collect marks partial when SharePoint settings are denied", async () => {
  const plugin = createM365Plugin(makeMockFetch({ denySharePoint: true }));
  const batch = await plugin.collect(createCollectContext({
    config: { tenant_id: "tid-1", client_id: "cid-1" },
    secrets: { client_secret: SECRET },
  }));
  assert.equal(batch.status, "partial");
  assert.equal(batch.records.find((r) => r.evidence_type === "access_control_config").collection_status, "partial");
});
