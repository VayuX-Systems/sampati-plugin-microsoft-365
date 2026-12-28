# Microsoft 365 Plugin Setup Guide (Least Privilege)

1. Go to **Microsoft Entra admin center → App registrations → New registration**.
2. Name it `Sampati Read-Only Evidence` (single tenant).
3. Under **API permissions → Add a permission → Microsoft Graph → Application permissions**, add:
   - `Organization.Read.All`
   - `User.Read.All`
   - `UserAuthenticationMethod.Read.All`
   - `Policy.Read.All`
   - `AuditLog.Read.All`
   - `SharePointTenantSettings.Read.All`
4. Click **Grant admin consent**.
5. Under **Certificates & secrets**, create a Client Secret (rotate every 90–180 days).
6. Enter `tenant_id`, `client_id`, and `client_secret` in Sampati CE.

## Known Limitations

- `SharePointTenantSettings.Read.All` and Conditional Access require appropriate Microsoft 365 / Entra ID licensing; missing permissions or licenses report `collection_status: "partial"`.
- No email bodies, attachments, or SharePoint file contents are read.
