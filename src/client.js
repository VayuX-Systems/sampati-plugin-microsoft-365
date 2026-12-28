import { httpError, normalizeBaseUrl, paginateCursor, retryAsync, safeFetch } from "./sdk.js";

export function createM365Client({
  tenantId,
  clientId,
  clientSecret,
  graphBaseUrl = "https://graph.microsoft.com/v1.0",
  loginBaseUrl = "https://login.microsoftonline.com",
  fetchImpl = globalThis.fetch,
  timeoutMs = 8000,
}) {
  const graphBase = normalizeBaseUrl(graphBaseUrl, "https://graph.microsoft.com/v1.0");
  const loginBase = normalizeBaseUrl(loginBaseUrl, "https://login.microsoftonline.com");
  let cachedToken = null;

  async function getAccessToken() {
    if (cachedToken) return cachedToken;
    const tokenUrl = `${loginBase}/${encodeURIComponent(tenantId)}/oauth2/v2.0/token`;
    const body = new URLSearchParams({
      client_id: clientId,
      client_secret: clientSecret,
      scope: "https://graph.microsoft.com/.default",
      grant_type: "client_credentials",
    }).toString();

    const res = await safeFetch(
      tokenUrl,
      {
        method: "POST",
        timeoutMs,
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body,
      },
      fetchImpl,
    );
    if (!res.ok) {
      const text = await res.text().catch(() => "");
      throw httpError(res.status, "Microsoft Entra OAuth token", text);
    }
    const data = await res.json();
    if (!data?.access_token) {
      throw new Error("Microsoft Entra token response missing access_token");
    }
    cachedToken = data.access_token;
    return cachedToken;
  }

  async function requestJson(pathOrUrl, { allowStatuses = [] } = {}) {
    const token = await getAccessToken();
    const url = pathOrUrl.startsWith("http://") || pathOrUrl.startsWith("https://")
      ? pathOrUrl
      : `${graphBase}${pathOrUrl.startsWith("/") ? "" : "/"}${pathOrUrl}`;

    return retryAsync(async () => {
      const res = await safeFetch(
        url,
        {
          method: "GET",
          timeoutMs,
          headers: {
            Accept: "application/json",
            Authorization: `Bearer ${token}`,
          },
        },
        fetchImpl,
      );
      if (allowStatuses.includes(res.status)) {
        return { ok: false, status: res.status, data: null };
      }
      if (!res.ok) {
        const text = await res.text().catch(() => "");
        throw httpError(res.status, `Microsoft Graph ${url}`, text);
      }
      return { ok: true, status: res.status, data: await res.json() };
    });
  }

  async function paginate(path, maxPages = 5) {
    return paginateCursor(
      async (cursor) => {
        const res = await requestJson(cursor ?? path);
        const items = Array.isArray(res.data?.value) ? res.data.value : [];
        return [items, res.data?.["@odata.nextLink"] ?? null];
      },
      { maxPages },
    );
  }

  return {
    getOrganization: () => requestJson("/organization?$select=id,displayName"),
    listUsers: () =>
      paginate("/users?$select=id,userType,accountEnabled,signInActivity&$top=100", 5),
    listMfaRegistrations: () =>
      requestJson("/reports/authenticationMethods/userRegistrationDetails?$top=100", {
        allowStatuses: [403, 404],
      }),
    listConditionalAccessPolicies: () =>
      requestJson("/identity/conditionalAccess/policies", { allowStatuses: [403, 404] }),
    getSharePointSettings: () =>
      requestJson("/admin/sharepoint/settings", { allowStatuses: [403, 404] }),
    listDirectoryAudits: () =>
      requestJson("/auditLogs/directoryAudits?$top=50&$select=id,activityDateTime,category,activityDisplayName,result", {
        allowStatuses: [403, 404],
      }),
  };
}
