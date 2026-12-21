# Changelog

All notable changes to Project ChronoFact are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.5.2] - 2026-12-21

### Added & Fixed
- **3-Tier Source Authority Ranking & Order-Invariant `FactVerifier` (`src/grounding/verifier.rs`)**: Ranked authoritative package registries and EOL feeds (`Tier 3`) and standards/advisory bodies (`Tier 2`) above generic web sources (`Tier 1`) with per-source contradiction scoping so authoritative registry ground truth deterministically supersedes stale blog claims regardless of array order (`158/158` Rust tests passing).

### Security & Distribution
- **Private Vulnerability Reporting, `SECURITY.md` & Fail-Closed One-Command Installers**: Enabled GitHub Private Vulnerability Reporting, added `SECURITY.md` and `CHANGELOG.md`, and published path-remapped Windows `x86_64` release binaries with fail-closed SHA-256 `install.ps1` and `install.sh` installers.

## [1.5.1] - 2026-12-20

### Security
- **Horizon Sync Lock, DNS Pinning, Trusted Config & `:3030` Perimeter**: Locked MCP `chronofact_horizon_sync` to operator URLs, removed CWD `servers.json` auto-discovery, pinned outbound DNS against rebinding TOCTOU, bounded chunked HTTP reads, enforced `CHRONOFACT_ADMIN_TOKEN` and `Sec-Fetch-Site`/`Origin` on `/api/*`, added `cost_totals_rollup` and atomic `SAVEPOINT` SQLite pruning, and added `proptest` fuzz harnesses.

### Changed
- **December 2026 Model Horizon Release Dates & EOL Aliases**: Synced verified release dates and retired/retiring model entries (`38` models tracked) in `data/model_horizon.json`.

## [1.5.0] - 2026-12-14

### Security
- **CVE Remediation & Gateway Sanitization**: Upgraded `vite` (`>=6.4.6`, CVE-2026-140097) and `rusqlite 0.44` (`libsqlite3-sys 0.41.0`, RUSTSEC-2026-0459), and enforced recursive `ContentSanitizer::sanitize_external_evidence` across gateway and MCP tool outputs.

[1.5.2]: https://github.com/ModernOps888/chronofact/compare/v1.5.1...v1.5.2
[1.5.1]: https://github.com/ModernOps888/chronofact/compare/v1.5.0...v1.5.1
[1.5.0]: https://github.com/ModernOps888/chronofact/compare/v1.4.2...v1.5.0
[1.4.2]: https://github.com/ModernOps888/chronofact/compare/v1.4.1...v1.4.2
