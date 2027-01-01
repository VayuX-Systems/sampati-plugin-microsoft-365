# Changelog

## 0.2.0 (2027-01-01)

- Rewritten in Rust on the Sampati Plugin SDK (`sampati-sdk` v0.1.4-beta); the plugin now ships as a native binary (`bin/sampati-plugin-microsoft-365`, `runtime: "binary"`) instead of a Node.js script.
- Behaviour is unchanged from 0.1.0: same manifest fields, config and secret names, OAuth 2.0 client credentials flow, health check, evidence records, error handling, and secret redaction.
- Declared `allowed_hosts: ["graph.microsoft.com", "login.microsoftonline.com"]` in the manifest.
- Build with `cargo build --release` and copy the binary into `bin/`; run tests with `cargo test`.

## 0.1.0 (2026-12-28)

- Initial release implementing Sampati Plugin SDK v1 stdio protocol (`microsoft.m365`).
- Zero external runtime dependencies with OAuth 2.0 client credentials flow for Microsoft Graph.
- Collects MFA registration, dormant users, Conditional Access policies, SharePoint external sharing settings, and directory audit log metadata.
