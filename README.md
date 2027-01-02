<p align="center"><img src="https://raw.githubusercontent.com/Sampati-Plugins/.github/main/assets/sampati-banner.png" alt="Sampati — Compliance, Proven. 55+ verified plugins." width="100%"></p>

# sampati-plugin-microsoft-365 — Microsoft 365

Official MIT-licensed Sampati platform plugin (`microsoft.m365`) for **Microsoft 365** — collects read-only MFA, user inventory, Conditional Access, SharePoint external sharing, and directory audit-log evidence via Microsoft Graph.

## Quickstart

This plugin is a native Rust binary built on the Sampati Plugin SDK
(`sampati-sdk` v0.1.4-beta). Build it and place the binary where
`manifest.yaml` expects it:

```bash
cargo build --release
mkdir -p bin
cp target/release/sampati-plugin-microsoft-365 bin/
```

Run the test suite with:

```bash
cargo test
```

The binary speaks the Sampati Plugin SDK v1 stdio protocol: it reads one
JSON request (`manifest`, `health_check`, or `collect`) from stdin and
writes one JSON response to stdout. It authenticates to Microsoft Graph
with the OAuth 2.0 client credentials flow and only talks to
`graph.microsoft.com` and `login.microsoftonline.com` (declared in
`allowed_hosts` in `manifest.yaml`).

See [docs/SETUP.md](docs/SETUP.md) for Entra ID App Registration setup and read-only Graph permissions.

## License

MIT — © VayuX Systems LLP

---

<sub>The Microsoft 365 name is a trademark of its owner. Sampati is not affiliated with or endorsed by Microsoft 365.</sub>
