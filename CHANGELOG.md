# Changelog

All notable changes to Project ChronoFact are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.5.3] - 2026-12-30

### Fixed & Optimized
- **Build-Cache Anti-Bloat Profiles (`Cargo.toml`)**: Configured `debug = "line-tables-only"` for `dev` and `test` profiles, `debug = false` for external crate dependencies (`[profile.dev.package."*"]`), and `strip = "symbols"` for `release` builds, shrinking full 22-suite `.pdb` debug symbols by ~85% (down to `398.4 MB` total across all 25 test and binary targets) while preserving full Rust file/line panic backtraces.
- **SQLite Incremental Auto-Vacuum, Orphan Session Pruning & Periodic Daemon Maintenance (`src/memory/mod.rs`, `src/memory/l2_ledger.rs`, `src/main.rs`)**: Enabled `PRAGMA auto_vacuum = INCREMENTAL` with full row-draining `PRAGMA incremental_vacuum` page reclamation (plus automatic one-time `VACUUM` upgrade for legacy DBs), pruned orphaned `sessions` rows beyond the retention cap once child `session_events` expire, and spawned a 6-hour background retention loop in `serve` and `mcp` daemon modes (`159/159` Rust tests passing).
- **Unlocked Windows Daemon Launcher & Workspace Maintenance Utility (`start.ps1`, `scripts/clean_workspace_bloat.ps1`)**: Updated `start.ps1` to launch from `bin\chronofact.exe` first (preventing Windows file locks on `target\release\chronofact.exe` during `cargo build --release` and `cargo clean`) and added a portable `scripts/clean_workspace_bloat.ps1` cache-cleanup helper.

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

[1.5.3]: https://github.com/ModernOps888/chronofact/compare/v1.5.2...v1.5.3
[1.5.2]: https://github.com/ModernOps888/chronofact/compare/v1.5.1...v1.5.2
[1.5.1]: https://github.com/ModernOps888/chronofact/compare/v1.5.0...v1.5.1
[1.5.0]: https://github.com/ModernOps888/chronofact/compare/v1.4.2...v1.5.0
[1.4.2]: https://github.com/ModernOps888/chronofact/compare/v1.4.1...v1.4.2
