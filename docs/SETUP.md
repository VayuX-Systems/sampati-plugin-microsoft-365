# Microsoft 365 Plugin Setup Guide (Least Privilege)

1. Build the plugin binary and place it in `bin/`:

   ```bash
   cargo build --release
   mkdir -p bin
   cp target/release/sampati-plugin-microsoft-365 bin/
   ```

2. Go to **Microsoft Entra admin center → App registrations → New registration**.
3. Name it `Sampati Read-Only Evidence` (single tenant).
4. Under **API permissions → Add a permission → Microsoft Graph → Application permissions**, add:
   - `Organization.Read.All`
   - `User.Read.All`
   - `UserAuthenticationMethod.Read.All`
   - `Policy.Read.All`
   - `AuditLog.Read.All`
   - `SharePointTenantSettings.Read.All`
5. Click **Grant admin consent**.
6. Under **Certificates & secrets**, create a Client Secret (rotate every 90–180 days).
7. Enter `tenant_id`, `client_id`, and `client_secret` in Sampati CE.

The plugin only talks to `graph.microsoft.com` and
`login.microsoftonline.com` (declared in `allowed_hosts` in
`manifest.yaml`): it requests an access token from the Entra token
endpoint with the OAuth 2.0 client credentials flow, then makes
read-only Microsoft Graph `GET` requests.

## Known Limitations

- `SharePointTenantSettings.Read.All` and Conditional Access require appropriate Microsoft 365 / Entra ID licensing; missing permissions or licenses report `collection_status: "partial"`.
- No email bodies, attachments, or SharePoint file contents are read.
