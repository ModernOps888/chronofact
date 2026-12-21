# Security Policy

## Supported Versions

Only the latest release branch receives security updates. Users running `v1.5.1` or earlier should upgrade to `v1.5.2` or newer.

| Version | Supported |
| ------- | --------- |
| 1.5.2+  | Yes       |
| <= 1.5.1 | No       |

## Reporting a Vulnerability

Please do **not** report undisclosed security vulnerabilities in public GitHub issues, discussions, or pull requests.

Use **GitHub Private Vulnerability Reporting** on this repository:

1. Navigate to [https://github.com/ModernOps888/chronofact/security/advisories/new](https://github.com/ModernOps888/chronofact/security/advisories/new) (or open the **Security** tab and click **Report a vulnerability**).
2. Include the affected ChronoFact version or commit hash, subcommand/mode (`mcp`, `serve`, `check-ci`, `horizon-sync`), reproduction steps or regression tests, and impact assessment (with tokens redacted).

We review private advisory submissions promptly, coordinate fixes and regression tests inside the private GitHub Security Advisory workspace, and credit reporters upon publication unless anonymity is requested.

## Security Boundary Scope

Project ChronoFact enforces the following epistemic, network, and local persistence controls (see also [docs/SECURITY_AUDIT.md](docs/SECURITY_AUDIT.md)):

- `#![forbid(unsafe_code)]` across the entire Rust crate
- Connection-time SSRF DNS pinning (`SafeSsrfDnsResolver`, `StaticGatewayDnsResolver`), IPv4/IPv6/NAT64/6to4/Teredo private-range blocking, redirect suppression on registry/EOL feeds, and bounded chunked HTTP response caps (`4 MiB` to `16 MiB`)
- Windows UNC, NT `\??\` device, reserved DOS device, and symlink path traversal guards (`SecurityValidator`), plus elimination of untrusted CWD `servers.json` auto-discovery
- Zero-width and Bidi override stripping, single-pass prompt-injection defanging (`ContentSanitizer`), recursive upstream gateway JSON output sanitization, pre-persistence secret redaction in SQLite WAL tables, and length-prefixed `CHRONOFACT-ATTESTATION:v2` HMAC-SHA256 attestations
- Strict `:3030` HTTP perimeter middleware (`Sec-Fetch-Site`, `Origin`, `CHRONOFACT_ADMIN_TOKEN`) and bounded `16 MiB` MCP stdio framing with a `64`-permit concurrency semaphore
