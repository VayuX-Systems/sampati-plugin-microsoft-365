import { fileURLToPath } from "node:url";
import { createM365Client } from "./client.js";
import { buildEvidenceRecord, sanitizeErrorMessage, servePlatformPlugin } from "./sdk.js";

export const PLUGIN_ID = "microsoft.m365";

export function getManifest() {
  return {
    schema_version: "1.0.0",
    id: PLUGIN_ID,
    name: "Microsoft 365",
    version: "0.1.0",
    plugin_type: "platform",
    sdk_version: ">=0.1.0,<0.2.0",
    runtime: "node",
    entrypoint: "src/plugin.js",
    command: ["node", "src/plugin.js"],
    description:
      "Official Sampati platform plugin for Microsoft 365 — collects read-only MFA, user, Conditional Access, external sharing, and directory audit-log evidence via Microsoft Graph.",
    author: "VayuX Systems LLP",
    license: "MIT",
    homepage: "https://github.com/VayuX-Systems/sampati-plugin-microsoft-365",
    permissions: [
      { scope: "Organization.Read.All", reason: "Read tenant metadata for health check and scoping.", read_only: true },
      { scope: "User.Read.All", reason: "Inventory users, account status, guest accounts, and sign-in recency.", read_only: true },
      { scope: "UserAuthenticationMethod.Read.All", reason: "Read MFA registration details for users and admins.", read_only: true },
      { scope: "Policy.Read.All", reason: "Inspect Conditional Access policies for MFA and access controls.", read_only: true },
      { scope: "AuditLog.Read.All", reason: "Verify directory audit logging and collect recent event metadata.", read_only: true },
      { scope: "SharePointTenantSettings.Read.All", reason: "Inspect external sharing configuration in SharePoint Online.", read_only: true },
    ],
    provides_evidence_types: [
      "identity_config",
      "access_control_config",
      "logging_config",
      "security_config",
    ],
    config_schema: [
      { name: "tenant_id", label: "Entra Tenant ID", type: "string", description: "Directory (tenant) ID from Microsoft Entra ID.", required: true, placeholder: "00000000-0000-0000-0000-000000000000" },
      { name: "client_id", label: "App Registration Client ID", type: "string", description: "Application (client) ID for the read-only Entra ID app registration.", required: true, placeholder: "11111111-1111-1111-1111-111111111111" },
      { name: "graph_base_url", label: "Microsoft Graph Base URL", type: "url", description: "Microsoft Graph v1.0 endpoint (defaults to global cloud).", required: false, default: "https://graph.microsoft.com/v1.0" },
      { name: "login_base_url", label: "Entra Login Base URL", type: "url", description: "Microsoft identity platform endpoint.", required: false, default: "https://login.microsoftonline.com" },
      { name: "dormant_days", label: "Dormant Account Threshold (Days)", type: "integer", description: "Flag enabled users with no sign-in beyond this many days.", required: false, default: 90, min_value: 7, max_value: 365 },
      { name: "client_secret", label: "App Registration Client Secret", type: "secret", description: "Client secret for the read-only Entra ID app registration.", required: true, secret: true },
    ],
  };
}

export function createM365Plugin(fetchImpl = globalThis.fetch) {
  function buildClient(ctx) {
    const tenantId = String(ctx.config?.tenant_id ?? "").trim();
    const clientId = String(ctx.config?.client_id ?? "").trim();
    const clientSecret = String(ctx.secrets?.client_secret ?? "").trim();
    if (!tenantId || !clientId || !clientSecret) {
      throw new Error("Missing required tenant_id, client_id, or client_secret");
    }
    const client = createM365Client({
      tenantId,
      clientId,
      clientSecret,
      graphBaseUrl: ctx.config?.graph_base_url,
      loginBaseUrl: ctx.config?.login_base_url,
      fetchImpl,
    });
    return { client, tenantId, secretValues: [clientSecret] };
  }

  return {
    manifest: getManifest,

    async healthCheck(ctx) {
      try {
        const { client, tenantId } = buildClient(ctx);
        const orgRes = await client.getOrganization();
        const org = orgRes.data?.value?.[0];
        return {
          ok: true,
          message: `Connected to Microsoft 365 tenant '${org?.displayName ?? tenantId}'`,
          details: { tenant_id: org?.id ?? tenantId, display_name: org?.displayName ?? null },
        };
      } catch (err) {
        return { ok: false, message: sanitizeErrorMessage(err, Object.values(ctx.secrets ?? {})) };
      }
    },

    async collect(ctx) {
      const { client, tenantId, secretValues } = buildClient(ctx);
      const dormantDays = Math.max(7, Math.min(365, Number(ctx.config?.dormant_days ?? 90)));
      const dormantCutoffMs = Date.now() - dormantDays * 24 * 60 * 60 * 1000;
      const records = [];
      const errors = [];

      const orgRes = await client.getOrganization();
      const orgName = orgRes.data?.value?.[0]?.displayName ?? tenantId;

      const users = await client.listUsers();
      const enabledMembers = users.filter((u) => u.accountEnabled && u.userType !== "Guest");
      const guestUsers = users.filter((u) => u.userType === "Guest");
      const dormantUsers = enabledMembers.filter((u) => {
        const last = u.signInActivity?.lastSignInDateTime;
        return last ? Date.parse(last) < dormantCutoffMs : false;
      });

      let idStatus = "complete";
      const idErrs = [];
      let mfaRegisteredCount = null;
      let adminMfaOk = false;
      const mfaRes = await client.listMfaRegistrations().catch((e) => {
        idErrs.push(sanitizeErrorMessage(e, secretValues));
        return { ok: false, status: 500, data: null };
      });
      if (mfaRes.ok && Array.isArray(mfaRes.data?.value)) {
        const regs = mfaRes.data.value;
        mfaRegisteredCount = regs.filter((r) => r.isMfaRegistered).length;
        const admins = regs.filter((r) => r.isAdmin);
        adminMfaOk = admins.length === 0 || admins.every((a) => a.isMfaRegistered);
      } else {
        idStatus = "partial";
        if (idErrs.length === 0) idErrs.push(`MFA report HTTP ${mfaRes.status}`);
      }

      const caRes = await client.listConditionalAccessPolicies().catch((e) => {
        idErrs.push(sanitizeErrorMessage(e, secretValues));
        return { ok: false, status: 500, data: null };
      });
      const caEnabledCount = caRes.ok && Array.isArray(caRes.data?.value)
        ? caRes.data.value.filter((p) => p.state === "enabled").length
        : null;
      if (!caRes.ok) {
        idStatus = "partial";
        idErrs.push(`Conditional Access HTTP ${caRes.status}`);
      }

      const idError = idErrs.length > 0 ? idErrs.join("; ") : null;
      if (idError) errors.push(`Identity: ${idError}`);

      const idRaw = ctx.sanitize({
        tenant_id: tenantId,
        organization_name: orgName,
        total_users: users.length,
        enabled_member_count: enabledMembers.length,
        guest_user_count: guestUsers.length,
        dormant_account_count: dormantUsers.length,
        mfa_registered_count: mfaRegisteredCount,
        conditional_access_enabled_count: caEnabledCount,
      });

      records.push(
        buildEvidenceRecord({
          evidence_type: "identity_config",
          resource_id: `m365:tenant:${tenantId}:identity`,
          resource_name: `${orgName} identity & MFA`,
          source_plugin_id: PLUGIN_ID,
          collection_status: idStatus,
          collection_error: idError,
          raw: idRaw,
          normalized: {
            ...idRaw,
            mfa_enabled_for_admins: adminMfaOk,
            account_inventory_current: true,
            dormant_account_count: dormantUsers.length,
            identity_lifecycle_managed: dormantUsers.length === 0,
            authentication_policy_enforced: (caEnabledCount ?? 0) > 0 && adminMfaOk,
          },
        }),
      );

      let spStatus = "complete";
      let spError = null;
      let sharingCapability = null;
      const spRes = await client.getSharePointSettings().catch((e) => {
        spStatus = "partial";
        spError = sanitizeErrorMessage(e, secretValues);
        return { ok: false, status: 500, data: null };
      });
      if (spRes.ok && spRes.data) {
        sharingCapability = spRes.data.sharingCapability ?? "unknown";
      } else {
        spStatus = "partial";
        spError = spError ?? `SharePoint settings HTTP ${spRes.status}`;
        errors.push(`Sharing: ${spError}`);
      }

      const acRaw = ctx.sanitize({
        tenant_id: tenantId,
        sharepoint_sharing_capability: sharingCapability,
        guest_user_count: guestUsers.length,
        conditional_access_enabled_count: caEnabledCount,
      });
      records.push(
        buildEvidenceRecord({
          evidence_type: "access_control_config",
          resource_id: `m365:tenant:${tenantId}:access`,
          resource_name: `${orgName} access & external sharing`,
          source_plugin_id: PLUGIN_ID,
          collection_status: spStatus,
          collection_error: spError,
          raw: acRaw,
          normalized: {
            ...acRaw,
            least_privilege_enforced:
              sharingCapability === "disabled" || sharingCapability === "existingExternalUserSharingOnly",
            access_control_policy_enforced: (caEnabledCount ?? 0) > 0,
          },
        }),
      );

      let logStatus = "complete";
      let logError = null;
      let auditEventsCount = null;
      const auditRes = await client.listDirectoryAudits().catch((e) => {
        logStatus = "partial";
        logError = sanitizeErrorMessage(e, secretValues);
        return { ok: false, status: 500, data: null };
      });
      if (auditRes.ok && Array.isArray(auditRes.data?.value)) {
        auditEventsCount = auditRes.data.value.length;
      } else {
        logStatus = "partial";
        logError = logError ?? `Directory audits HTTP ${auditRes.status}`;
        errors.push(`AuditLogs: ${logError}`);
      }

      const logRaw = ctx.sanitize({
        tenant_id: tenantId,
        recent_directory_audit_event_count: auditEventsCount,
      });
      records.push(
        buildEvidenceRecord({
          evidence_type: "logging_config",
          resource_id: `m365:tenant:${tenantId}:audit-logs`,
          resource_name: `${orgName} directory audit logs`,
          source_plugin_id: PLUGIN_ID,
          collection_status: logStatus,
          collection_error: logError,
          raw: logRaw,
          normalized: {
            ...logRaw,
            central_logging_active: auditRes.ok,
            security_monitoring_active: auditRes.ok,
            logs_available_for_monitoring: auditRes.ok,
          },
        }),
      );

      records.push(
        buildEvidenceRecord({
          evidence_type: "security_config",
          resource_id: `m365:tenant:${tenantId}:posture`,
          resource_name: `${orgName} security posture`,
          source_plugin_id: PLUGIN_ID,
          collection_status: [idStatus, spStatus, logStatus].includes("partial") ? "partial" : "complete",
          raw: ctx.sanitize({
            tenant_id: tenantId,
            admin_mfa_enforced: adminMfaOk,
            audit_logging_active: auditRes.ok,
            conditional_access_enabled_count: caEnabledCount,
            sharepoint_sharing_capability: sharingCapability,
          }),
          normalized: {
            mfa_enabled_for_admins: adminMfaOk,
            security_logging_enabled: auditRes.ok,
            log_monitoring_enabled: auditRes.ok,
            access_control_enabled: (caEnabledCount ?? 0) > 0,
          },
        }),
      );

      return {
        status: records.some((r) => r.collection_status === "partial") ? "partial" : "complete",
        records,
        errors,
      };
    },
  };
}

export const plugin = createM365Plugin();

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  await servePlatformPlugin(plugin);
}
