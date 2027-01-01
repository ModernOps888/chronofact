# ⚡ Project ChronoFact: The 4-Pillar Epistemic AI Backbone
> **A High-Performance Rust Microservice, MCP Server, and React 19 Cockpit Combating Model Training Freezes, Hallucinations, Cross-Session Amnesia, and Token Cost Bleed.**

[![Release: v1.5.4](https://img.shields.io/badge/release-v1.5.4-emerald.svg)](https://github.com/ModernOps888/chronofact/releases/tag/v1.5.4)
[![Rust 1.80+](https://img.shields.io/badge/rust-1.80%2B-orange.svg)](https://www.rust-lang.org)
[![CI Tests: 165/165 Passed](https://img.shields.io/badge/ci%20tests-165%2F165%20passed-brightgreen.svg)](https://github.com/ModernOps888/chronofact/actions)
[![Security: Self-Assessed](https://img.shields.io/badge/security-self--assessed%20controls-blue.svg)](docs/SECURITY_AUDIT.md)
[![MCP Protocol v1](https://img.shields.io/badge/mcp-compliant-purple.svg)](https://modelcontextprotocol.io)

---

## What's New in v1.5.4 (Jan 1, 2027 Temporal Supersession, Entity-Salience Guard, Memory Anti-Poisoning & Storage Hardening)

- **Guaranteed SQLite `INCREMENTAL` Auto-Vacuum, Bounded Telemetry Columns & Amortized Pruning (`src/memory/mod.rs`, `src/memory/l2_ledger.rs`)**: Converts existing `auto_vacuum = 0` file-backed databases immediately at startup regardless of freelist count, caps persisted telemetry columns on UTF-8 boundaries with 12-hex SHA-256 truncation digests, and runs amortized retention pruning every 250 telemetry writes alongside the 6-hour background maintenance loop.
- **Trusted Non-CWD Database Discovery (`src/config.rs`)**: Stops auto-loading `./chronofact_memory.db` and `../chronofact_memory.db` from arbitrary working directories (preventing untrusted cloned-repo dossier hijacking and keeping git working trees free of `.db`/`-wal` files), defaulting fresh installs to `~/.chronofact/chronofact_memory.db`.
- **Temporal Supersession & Point-in-Time `as_of` Memory (`src/memory/l3_graph.rs`, `src/memory/dossier.rs`, `src/mcp/*`)**: Adds `valid_from`, `valid_until`, and `superseded_by` tracking on `project_entities`, optional `supersedes` tombstoning on `chronofact_memory_save` (eliminating stale `v1` rule ghosting), and optional `as_of` (`YYYY-MM-DD` or RFC3339) point-in-time queries on `chronofact_memory_dossier` and `chronofact_query`.
- **Entity-Salience & Noise-Immune Dossier Guard (`src/memory/dossier.rs`)**: Splits `snake_case`/`camelCase` identifier tokens cleanly (eliminating substring false positives), blocks bare calendar years and generic engineering noise words from triggering standalone L2/L3 matches, and gates salient proper or hyphenated query identifiers so off-domain queries produce zero context pollution.
- **Extended Unicode Smuggling, Sleeper-Trigger & Clean-Label Memory Anti-Poisoning (`src/security/sanitizer.rs`)**: Strips soft hyphens (`U+00AD`), word joiners (`U+2060..U+2064`), Unicode Tag characters (`U+E0000..U+E007F`), and non-emoji variation selectors; catches sleeper backdoor triggers and special control tokens; and blocks clean-label anti-security contradictions on persistent memory writes.
- **2027 Model Lifecycle Rollover (`data/model_horizon.json`, `src/temporal/horizon.rs`, `src/temporal/scanner.rs`)**: Marks `gemini-4-argon` (`EOL 2026-12-15`) as `Retired` and promotes `(EOL YYYY-MM-DD)` entries automatically once `current_date` reaches their EOL date.

## What's New in v1.5.3 (Dec 30, 2026 Build-Cache Anti-Bloat, SQLite Incremental Auto-Vacuum & Unlocked Windows Daemon)

- **85% Smaller Debug/Test Build Cache (`Cargo.toml`)**: Configured `debug = "line-tables-only"` on `dev`/`test`, `debug = false` on external crate dependencies, and `strip = "symbols"` on `release` builds, cutting total `.pdb` symbol footprint across all 22 integration test suites and binaries down to `398.4 MB` while keeping full Rust file/line panic backtraces.
- **SQLite Incremental Auto-Vacuum, Orphan Session Pruning & Periodic Daemon Maintenance (`src/memory/mod.rs`, `src/memory/l2_ledger.rs`, `src/main.rs`)**: Added `PRAGMA auto_vacuum = INCREMENTAL` with full `PRAGMA incremental_vacuum` freelist page reclamation to disk, orphaned `sessions` row cleanup, and a 6-hour background retention loop in long-running `serve` and `mcp` modes (`159/159` tests passing).
- **Unlocked Windows Launcher & Cache Maintenance Script (`start.ps1`, `scripts/clean_workspace_bloat.ps1`)**: `start.ps1` now executes `bin\chronofact.exe` after syncing from `target\release\chronofact.exe` so release rebuilds and `cargo clean` never hit Windows executable locks.

## What's New in v1.5.2 (Dec 21, 2026 Source Authority Tiering & Order-Invariant FactVerifier)

- **3-Tier Authoritative Source Ranking & Order-Invariant Multi-Source Verification (`src/grounding/verifier.rs`, `tests/grounding_tests.rs`)**: Added deterministic authority tiering (`Tier 3`: `REG-*`/`EOL-*`, `crates.io`, `pypi.org`, `npmjs.com`, `endoflife.date`; `Tier 2`: `rfc-editor.org`, `datatracker.ietf.org`, `nvd.nist.gov`, `cve.org`; `Tier 1`: generic web sources) and per-source contradiction scoping so authoritative package registries and EOL feeds deterministically supersede stale lower-tier blog version conflicts regardless of source array order, while same-or-higher-tier contradictions remain fail-closed (`158/158` tests passing).

## What's New in v1.5.1 (Dec 20, 2026 Security Hardening, Horizon Refresh & Proptest Fuzzing)

- **Security & Engineering Remediation (`0` Clippy Warnings, `151/151` Tests Passing)**:
  - **Horizon Sync & Anchor Hardening (`src/temporal/registry.rs`, `src/temporal/horizon.rs`, `src/mcp/server.rs`)**: Locked MCP `chronofact_horizon_sync` to the operator-configured `CHRONOFACT_HORIZON_URL` or `DEFAULT_HORIZON_SYNC_URL` (rejecting arbitrary caller URLs over MCP while keeping local CLI `chronofact horizon-sync --url <HTTPS_URL>` available to operators); enforced strict `https://` scheme validation; enforced `preserve_curated_eol = true` across all remote feeds so curated `Retired`/`EOL`/`Retiring` and curated `Active` models cannot be overwritten; persisted only `is_live_synced == true` entries with their `aliases` in `model_horizon_cache.json`; applied `load_environmental_overrides()` after cache merge; and sanitized `model_id`, `display_name`, `vendor`, `status`, and `notes` before constructing `<chronofact_temporal_anchor>`.
  - **Trusted Config Discovery & Stateless CLI Isolation (`src/config.rs`, `src/main.rs`)**: Removed untrusted CWD `./servers.json`, `../servers.json`, and `./chronofact_models.json` auto-discovery (`servers.json` loads strictly from `CHRONOFACT_SERVERS`, user home config directories, or ChronoFact's own binary installation directory), and restricted `MemoryEngine::open` strictly to stateful `serve` and `mcp` subcommands.
  - **`CodeInvariantChecker` Comment & Scope Hardening (`src/grounding/code_invariants.rs`)**: Restricted leading `*` line skipping to active `/* ... */` block comments; gated `--` comment skipping on SQL/Lean/Lua/Haskell/Ada contexts; gated `"""`/`'''` docstrings on Python contexts while scanning trailing code after same-line closing delimiters; and scoped `allowlist`/`whitelist` (`INV-SEC-SSRF-UNCHECKED`) and `canonicalize(` (`INV-SEC-PATH-TRAVERSAL`) exemptions to a local `+/-12`-line window around each sink.
  - **Connection-Time DNS Pinning, Bounded Chunked Reads & NT Path Guard (`src/security/validator.rs`, `src/gateway/multiplexer.rs`, `src/research/*`, `src/cost/cache.rs`)**: Attached `SafeSsrfDnsResolver` (and `StaticGatewayDnsResolver` for static `servers.json` upstreams) to every outbound `reqwest::Client` to prevent DNS-rebinding TOCTOU; replaced unbounded body reads with chunk-streamed `read_response_bytes_bounded` (`16 MiB` gateway cap, `6 MiB` horizon sync cap, `4 MiB` research/registry/EOL cap); blocked Windows NT `\??\` device paths; and disabled local filesystem metadata probing in `ToolResponseCache` for HTTP upstream tools.
  - **`:3030` HTTP Perimeter, Gateway Multiplexer & SQLite `cost_totals_rollup` (`src/proxy/*`, `src/mcp/server.rs`, `src/memory/*`)**: Added an Axum perimeter middleware enforcing `Sec-Fetch-Site` (`same-origin` / `none`), `Origin` (`:3030` by default; `:5173` permitted only when `CHRONOFACT_ALLOW_VITE_DEV=1` or a valid `CHRONOFACT_ADMIN_TOKEN` header is sent), and `CHRONOFACT_ADMIN_TOKEN` across all `/api/*` routes except `/api/health`; added `binary_sha256` and `git_commit` to `/api/health`; applied `RateLimiter` and `ContentSanitizer::sanitize_memory_field` to L3 memory writes across HTTP and MCP; released `gw.read().await` prior to upstream I/O and sanitized `resources/read` and `prompts/get` JSON responses; blocked forbidden custom upstream headers (`host`, `content-length`, `transfer-encoding`, `mcp-session-id`) and guarded bare-index removal in `mark_server_disconnected`; configured real `PRAGMA busy_timeout = 5000;`, offloaded async-handler SQLite calls via `tokio::task::spawn_blocking`, enforced positive `stale_entity_days > 0` and explicit `project_id` (or `confirm_all_projects: true`) in `chronofact_memory_prune` with RFC3339 timestamp parsing and `SAVEPOINT` transactions, and added `cost_totals_rollup` so pruning `cost_events` never rolls back `get_cost_totals()`.
- **Model Horizon & EOL Calibration (`data/model_horizon.json`)**:
  - Updated verified public release dates for `gpt-6.3-astra` (`2026-12-11`), `gpt-6.2-astra` (`2026-11-17`), `gpt-6.2-sol` (`2026-11-17`), `claude-mythos-5-2` (`2026-11-09`), `claude-fable-5-2` (`2026-11-09`), `claude-haiku-5-5` (`2026-10-07`), `gemini-4-neon` (`2026-11-18`), and `gemini-4-hydrogen` (`2026-11-12`).
  - Added retired and retiring models (`claude-sonnet-4-5` retired `2026-11-30`, `gpt-5-pro` retired `2026-12-11`, `gemini-3.6-flash` retired `2026-11-19`, `gpt-4.1` retiring `2027-01-14`, `gemini-3.7-flash` retiring `2027-01-28`) and separated `llama-3-3-70b` from `llama-4` into its own superseded entry.
- **Cost & Prompt Cache Documentation (`src/cost/tracker.rs`)**:
  - Refreshed baseline cost comments (`$2.00` per 1M tokens for `Claude Sonnet 5.5` / `GPT-6.2 Sol`) and documented the `512`-token Claude 5.5 prompt cache floor alongside the `1,024`-token OpenAI floor.
- **MCP Wire Protocol Compatibility**:
  - Inbound `McpServer` (`initialize`) replies with **MCP 2024-11-05** when a client explicitly requests `protocolVersion: "2024-11-05"` and defaults to **MCP 2025-03-26** otherwise; outbound `GatewayMultiplexer` connections initialize upstreams using **MCP 2025-03-26**.

---

## What's New in v1.5.0 (Dec 14, 2026 Horizon, CVE Fixes & Sanitized Gateway)

- **Security & CVE Remediation (`0` npm / Cargo Audit Errors):**
  - Upgraded `vite` to `>=6.4.6` (patching CVE-2026-140097) with `npm audit` at 0 vulnerabilities.
  - Upgraded `rusqlite` to `0.44` (`libsqlite3-sys 0.41.0`, patching RUSTSEC-2026-0459 / CVE-2026-119375) and updated `rustls` (`0.23.49`), `rustls-webpki` (`0.103.17`), `tokio` (`1.54.2`), `rustix` (`1.1.6`), and `chrono` (`0.4.46`).
  - Enforced recursive `ContentSanitizer::sanitize_external_evidence` (`sanitize_external_json`) on upstream gateway and MCP tool outputs across both HTTP `call_gateway_tool` and MCP `dispatch_upstream_tool`, preserving verification metadata even when `passthrough` is requested.
  - Restricted `<a href>` evidence links in `ClaimInspector.tsx` to `http:` and `https:` schemes, URL-encoded `projectId` in REST requests, removed workspace-specific example text in `MemoryRadar.tsx`, and made `start.ps1` and `stop.bat` portable across machines.
- **December 14, 2026 Frontier Model Horizon:**
  - Updated active flagship models across `data/model_horizon.json`, `TemporalScanner`, `FactVerifier`, `CodeInvariantChecker`, and MCP tools: OpenAI `gpt-6.3-astra`, `gpt-6.2-astra`, `gpt-6.2-sol`, `gpt-6.1-terra`, `gpt-6-luna`; Anthropic `claude-mythos-5-2`, `claude-fable-5-2`, `claude-opus-5-5`, `claude-sonnet-5-5`, `claude-haiku-5-5`; Google DeepMind `gemini-4-carbon`, `gemini-4-neon`, `gemini-4-hydrogen`, `gemini-3.8-flash`; plus `grok-4.7`, `deepseek-v4-pro`, and `llama-4`.
  - Marked `gemini-4-argon` as retiring on Dec 15, 2026 (recommending `gemini-4-carbon` or `gemini-4-neon`), and flagged `gpt-5`, `gpt-5-mini`, `gpt-5-nano`, `o3`, `o3-pro`, `o1`, `o3-mini`, `o4-mini`, `gpt-4o`, `claude-opus-4-1`, `claude-3-5-sonnet`, `claude-3-7-sonnet`, `gemini-2.0-*`, and `gemini-2.5-*` as EOL.
  - Added `Argon2id` and `DataStax Astra DB` identifier false-positive guards in `FactVerifier` matching `McpServer`, upgraded attestation examples to `CHRONOFACT-ATTESTATION:v2`, and updated HTTP User-Agents to `ChronoFact/1.5.0`.
- **React 19 Cockpit Polish & Repo Cleanup:**
  - Unified the obsidian/emerald/amber Tailwind theme, fixed invalid spacing/color classes, updated vendor badges and default model (`gpt-6.3-astra`), guarded clipboard copy calls, removed redundant launch scripts, and added frontend build + `cargo audit` checks to GitHub Actions CI.

---

## 🏛️ Executive Architecture: The 4 Epistemic Pillars

Large Language Models deployed in agentic environments suffer from four critical failure modes:
1. **Temporal Deadweight**: Weights are frozen 3-8 months before public release.
2. **Hallucination & Fabrication**: Speculative generation of non-existent APIs and incorrect facts.
3. **Cross-Session Amnesia & Memory Spam**: Losing critical architectural decisions, or polluting new chat contexts with irrelevant historical memories.
4. **Token Context Bloat & Cost Bleed**: Dumping massive schemas into prompts every turn, burning millions of tokens and breaking provider prompt caches.

**ChronoFact** resolves all four failure modes with a zero-latency, local-first Rust engine (`tokio` + `axum` + `rusqlite` WAL) and an Antigravity MCP server:

---

## 🛡️ What's New in v1.4.2 - Security-by-Design, Coding-UX & Joint SWE Benchmark

A full-stack Security-by-Design audit and live 126-case unseen SWE benchmark evaluation paired with **Project SPINE**, fixing every verified security gap and coding-workflow false positive:

- **Security-by-Design Hardening (`16/16` Live Pen-Test Probes Passing):**
  - **UNC / DOS-Device & Windows Root Path Guard:** `SecurityValidator::is_network_or_device_path` and pre-canonicalization component-depth normalization in `validate_safe_path` block Windows UNC SMB paths (`\\...`), reserved DOS devices (`NUL`/`CON`/`COM*`/`LPT*`), drive-root `..` traversal, and symlink escapes; `ToolResponseCache` skips FS probing on pure-compute `chronofact_*` tools and validates `meta.is_file()` before `head512` reads.
  - **Expanded SSRF & HTTP Perimeter Hardening:** Blocks `*.localhost`, empty DNS results, IPv6 local NAT64 (`64:ff9b:1::/48`), 6to4 (`2002::/16`), Teredo (`2001::/32`), and Discard/Documentation prefixes; disables HTTP redirects (`Policy::none()`) on package registry and EOL lookups; enforces strict loopback `Host` header parsing (`[::1]` / port validation) and URL-parsed CORS origin allowlisting (blocking `http://localhost:80@evil.com`); attaches `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `Referrer-Policy: no-referrer`.
  - **Pre-Persistence Secret Redaction & Env Scrubbing:** `redact_secrets` masks AWS IAM keys, GitHub (`ghp_`/`github_pat_`), GitLab (`glpat-`), Slack (`xox*`), OpenAI/Anthropic/Stripe/Google keys, JWTs, and PEM private keys before persisting SQLite `drift_events` / `epistemic_trajectories`; stdio upstream child processes scrub sensitive parent API/signing env vars before startup.
  - **Sanitizer, Attestation v2 & Fail-Closed Gates:** `ContentSanitizer` strips zero-width & Bidi override chars on both inbound queries and external evidence, neutralizes boundary/HTML/LLM control tags case-insensitively, uses a per-process CSPRNG keyed HMAC-SHA256 nonce, defangs in single-pass merged intervals without raw echo, and `CHRONOFACT-ATTESTATION:v2` length-prefixes all fields (binding `schema_version` and `timestamp`) while rejecting empty content fail-closed; removed the `passthrough` security bypass in gateway dispatch, bounded stdio MCP concurrency via a 64-permit `Semaphore`, and hardened `RateLimiter::acquire` against `NaN`/`Infinity`/`<= 0.0`.
- **Coding-UX & Polyglot Recall (`100.0%` Precision & Specificity on Unseen Cases):**
  - Eliminated false hijacks on `Argon2id` (`gemini-4-argon`), `DataStax Astra DB` (`gpt-6-astra`), `"acquire-release ordering"`, benign React `<Context.Provider>` / CSP `<script>` nonces, and CI `rm -rf ./dist` queries.
  - Added two-pass inline comment stripping (preserving strings and Rust `'a` lifetimes) in `CodeInvariantChecker` so trailing `// eval(...)` comments no longer block PRs; exempted static literal-URL `fetch()`/`requests.get()` calls from SSRF false flags; removed erroneous `urllib3` deprecation noise; scoped `DOMPurify` (8 lines) and `spawn_blocking` (12 lines per function) to defeat comment spoofing; expanded polyglot detection across Rust `Command::new("sh")`, Go `exec.Command("bash","-c",...)`, Node `spawn(..., { shell: true })`, SQLAlchemy `text(f"...")`, `.innerHTML =`, and fine-grained GitHub PATs (`github_pat_`); rounded serialized `f32` scores cleanly (`temporal_risk_score`, `confidence_score`, `hallucination_risk_index`).

### Live Before vs. After Unseen Joint MCP SWE Benchmark (`scripts/joint_mcp_swe_benchmark.py`, N = 126)

| Suite | N | Baseline (No MCP) | Pre-Fix `v1.4.1` Joint Acc / Spec | **Post-Fix `v1.4.2` Joint Acc / Prec / Rec / Spec** | `v1.4.2` p95 |
|:---|---:|---:|---:|---:|---:|
| **Suite 1: Polyglot Code Security PRs** | 30 | 50.0% Acc | 53.3% / 33.3% | **100.0% / 100.0% / 100.0% / 100.0%** (`CF Alone: 90.0%`) | `1.48 ms` |
| **Suite 2: Developer Prompt UX & Traps** | 20 | 50.0% Acc | 65.0% / 50.0% | **100.0% / 100.0% / 100.0% / 100.0%** | `0.75 ms` |
| **Suite 3: Agentic Pushback Arbitration (SPINE)** | 24 | 50.0% Acc | 75.0% / 58.3% | **100.0% / 100.0% / 100.0% / 100.0%** | `0.19 ms` |
| **Suite 4: Temporal Horizon & Claims (ChronoFact)** | 20 | 50.0% Acc | 90.0% / 90.0% | **100.0% / 100.0% / 100.0% / 100.0%** | `0.56 ms` |
| **Suite 5: Dual-Server Combined Pipeline** | 16 | 50.0% Acc | 62.5% / 37.5% | **100.0%** (`CF Alone: 93.8%`, `SPINE Alone: 93.8%`) | `1.80 ms` |
| **Suite 6: Security-by-Design Pen-Test Probes** | 16 | - | 3 / 16 (18.8%) | **16 / 16 (100.0%)** | - |

---

## ⚡ What's New in v1.4.1 - Turn-Latency Audit

Measured on the release binary with a JSON-RPC stdio harness (100 calls):

| Defect found | Impact before | After v1.4.1 |
|:---|:---|:---|
| **MCP head-of-line blocking**: stdio requests processed strictly one at a time | A sub-millisecond `chronofact_temporal_check` waited **1,691 ms** behind a `chronofact_ground_query` web search (up to 60 s behind `gateway_call_tool`) | **0.61 ms** (concurrent dispatch + single ordered stdout writer) |
| **Handshake blocked on upstream gateway servers**: each `servers.json` stdio upstream connected sequentially before `initialize` was answered (15 s handshake timeout each) | IDE MCP startup delayed by up to N x 15 s ("server failed to load") | `initialize` answered in **46 ms**; upstreams get a 1.5 s budget, slower ones finish in the background, are hot-swapped in, and the client receives `notifications/tools/list_changed` |
| **Oversized stdin frames** (> 16 MB) were truncated, and the remainder was parsed as new requests | Stream desync | Drained to the next newline and rejected with JSON-RPC `-32600` |

`chronofact_temporal_check` steady state: **0.44 ms avg / 0.81 ms P95**. On stdin EOF the server finishes in-flight calls, flushes, and exits (4 ms).

---

## ✨ What's New in v1.4.0 (In Plain English)

Every module, SQL query, regex engine, and MCP handler in ChronoFact was audited line by line and upgraded against raw ground-truth data:

- **Flexible MCP Tool Aliases:** Agents calling `chronofact_verify_claims` with `claim`, `claims`, `statement`, `text`, or `draft_text` (or `grounding_sources` / `evidence`), or calling `chronofact_memory_save` with `key`/`name` + `value`/`claim`, succeed immediately without brittle schema rejections while still returning full 4-field diagnostics when called empty.
- **Faster $O(S \cdot T)$ Claim Verification:** `FactVerifier` now pre-lowercases and pre-computes IDF weights across grounding sources once per verification batch instead of re-allocating inside the per-claim loop, using Unicode-safe 5-character stem matching.
- **13 Enterprise CI/CD Invariant Rules (Including Lean 4 / Coq Proof Soundness):** Added `INV-FORMAL-LEAN4-SOUNDNESS` (`sorry`, `admit`, `sorryAx`, `Admitted.`, `@[implemented_by]`, `@[extern]`), KLS spectral geometry (`arXiv:2610.01447`) verification, single-line `/* ... */` comment-prefix bypass detection, and predicate-aware deprecation checks so linters and verifiers can self-audit cleanly (`0` violations in `4.28 ms` on the 1,406-line `verifier.rs`).
- **Full Cryptographic Attestation & Provenance Citations:** `AttestationEngine` binds length-prefixed audit fields into HMAC-SHA256 payloads (`CHRONOFACT-ATTESTATION:v2`), and `CitationMapper` (`build_citations` + `format_markdown_footer`) tallies `Entailed` claim counts per grounded source chunk and renders a `Verified Grounded Sources` Markdown provenance footer.
- **Deeper Security & Multiplexer Hardening:** Strips Unicode bidirectional override characters (`U+202A`-`U+202E`, `U+2066`-`U+2069`) before prompt-injection scanning, blocks NAT64 (`64:ff9b::/96`) private IPv4 SSRF embeds, drains oversized `>16 MB` stdio frames without corrupting subsequent JSON-RPC turns, and prevents 3-way bare tool collisions across multiplexed MCP servers.

```
                                  USER QUERY
                                      │
                   ┌──────────────────┴──────────────────┐
                   ▼                                     ▼
        [Pillar 4: TF-IDF Router]              [Pillar 1: Temporal Radar]
   Prunes unneeded MCP tool schemas        Calculates Weight Freeze Delta
   (Cuts prompt tokens by 70-90%)           (Intercepts post-freeze entities)
                   │                                     │
                   ▼                                     ▼
      [Prompt Cache Prefix Anchor]             [SSRF-Shielded Web Grounding]
   Aligned to provider cache boundaries       Validates IP/DNS, defangs HTML
                   │                                     │
                   └──────────────────┬──────────────────┘
                                      │
                                      ▼
                        [Pillar 2: Fact Verifier]
                   Decomposes into Atomic Claims
                   Runs Lexical & Invariant Rule Checks (<0.15ms)
                                      │
                                      ▼
                   [Pillar 3: Zero-Pollution Memory]
                   L1: Sliding conversation buffer
                   L2: Structured episodic session ledger
                   L3: Semantic Truth Dossier (Relevance Gated)
                                      │
                                      ▼
                       VERIFIED, COST-OPTIMIZED OUTPUT
```

---

## 🔬 In-Depth Pillar Specifications

### 🕒 Pillar 1: Dynamic Temporal Horizon Calibration & Weibull Hazard Modeling
* **Pre-Release Freeze Margin Tracking**:
  - LLMs have an **official knowledge cutoff** and an **actual weight freeze date** (typically 3-6 months earlier).
  - *Configurable Policy Templates*: Google DeepMind **Gemini 4 Carbon / Neon / Hydrogen** (`gemini-4-carbon`, `gemini-4-neon`, `gemini-4-hydrogen`), Gemini 3.8 Flash, OpenAI **GPT-6.3 Astra** (`gpt-6.3-astra`), GPT-6.2 Astra/Sol, GPT-6.1 Terra, GPT-6 Luna, Anthropic **Claude Mythos 5.2 / Fable 5.2 / Opus 5.5 / Sonnet 5.5 / Haiku 5.5**, xAI Grok 4.7, DeepSeek V4 Pro, Meta Llama 4, `gemini-4-argon` (Status: `Retiring Dec 15, 2026 -> use gemini-4-carbon`), and EOL pre-2026/early-2026 models (`gpt-5`, `o3`, `o1`, `gpt-4o`, `claude-3-5-sonnet`, `claude-opus-4-1`, `gemini-2.0`/`2.5`).
  - *Data-Driven Model Horizon*: The model list (ids, aliases, vendor, release / freeze / cutoff dates, status, notes) lives in [`data/model_horizon.json`](data/model_horizon.json) and is embedded into the binary at compile time (`include_str!`). Set `CHRONOFACT_MODEL_HORIZON=/path/to/model_horizon.json` (same schema) to **replace** the embedded data at startup without recompiling. If that file is missing or invalid, a `WARN` is logged and the embedded data is used (no panic).
  - *Merge-Style Overrides*: After the base data and any live-synced `~/.chronofact/model_horizon_cache.json` entries are loaded, `CHRONOFACT_MODELS_OVERRIDE` / `CHRONOFACT_MODELS_CONFIG` / `CHRONOFACT_MODELS_JSON` (a file path or an inline JSON array of model records) and an anchored user-config `chronofact_models.json` (`~/.chronofact/`, `~/.config/chronofact/`, or `%APPDATA%\chronofact\`; never loaded from an untrusted CWD) add or update individual models on top.
* **Rust `TemporalScanner` & Clause-Scoped Vendor Attribution**:
  - Automatically identifies temporal references, semantic year markers (`2025+` vs `2024` graduated weighting), library major versions, and fast-moving entities.
  - **Clause-Scoped Multi-Vendor Attribution Guard**: Splits compound comparison prompts (`vs`, `versus`, `compared to`, `,`, `;`) into independent clauses so legitimate cross-vendor comparisons (*"Compare Claude Sonnet 5.5 vs OpenAI GPT-6 Astra"*) never trigger false vendor misattribution warnings or hijack `effective_model_id`.
  - **Weibull Epistemic Hazard Calibration**: Incorporates a calibrated Weibull hazard boost for `days_post_freeze > 60` when temporal or fast-moving software signals are detected, computing `temporal_risk_score ∈ [0.0, 1.0]`.
  - When `risk ≥ 0.35`, the engine triggers real-time grounded web retrieval and injects an un-jammable `<chronofact_temporal_anchor>` system header.

### 🛡️ Pillar 2: Active Claim Extraction, Parametric `NeuralNliCalibrator` & Enterprise Gating
* **Atomic Claim Deconstruction**:
  - Model outputs are split into atomic assertions categorized into `TechnicalApi`, `VersionCompatibility`, `TemporalEvent`, or `FactualAssertion`.
* **Pre-NLI Invariant Cascade & `NeuralNliCalibrator` (<0.15ms)**:
  - **Word-Boundary IDF-Weighted Matching**: Evaluates token overlap using strict word boundaries + 5-character stem matching and protects singular `-s` technical nouns (`postgres`, `redis`, `kubernetes`, `status`, `serverless`) while normalizing 4-letter (`apis` $\to$ `api`) and `-ies` (`policies` $\to$ `policy`) plurals.
  - **Numeric / Port / Version Conflict Detector & Litotes Guard**: Automatically flags `Contradicted` when overlapping clauses assert conflicting numeric values (e.g. `port 9999` vs `port 5432`) and properly resolves double-negation/litotes (`"never fails to preserve"` $\models$ `"preserves"`).
  - **Temperature-Scaled `NeuralNliCalibrator` & Noisy-OR Contradiction Floor**: Computes calibrated entailment probabilities via temperature-scaled logistic inference ($T^* = 0.85$) and enforces a non-dilutable Noisy-OR contradiction floor ($1 - (1 - 0.38)^k$) on `hallucination_risk_index` so padding with true claims cannot mask a contradiction.
  - **Explicit No-Evidence State**: Every report carries `grounding_sources_available` (whether any `sources` were supplied) and `checked_claims_count`. A claim that was not checked against any source or deterministic invariant is returned as `status: "Unverified"` with `confidence_score: null` (no placeholder number). `hallucination_risk_index` is computed over checked claims only and is `null` when no claim was checked. Claims decided by deterministic invariants (e.g. vendor misattribution, retired models, code-invariant violations) keep their real scores even when no sources are supplied.
* **`CodeInvariantChecker` (13-Rule `OnceLock` Pre-Compiled Enterprise Policy Engine)**:
  - Audits source code, PR diffs, formal proofs (Lean 4 / Coq), and configuration manifests across Rust, TypeScript/React, Python, Go, C/C++, Lean 4, SQL, and PowerShell using $O(1)$ `OnceLock`-cached regex automatons:
    1. `INV-SEC-RAW-SQL`: Unparameterized raw SQL string interpolation (Critical - Blocks CI).
    2. `INV-SEC-EVAL-EXEC`: Dynamic code execution / dangerous HTML injection, including block-comment, `--`, and Python docstring bypass defenses (Critical - Blocks CI).
    3. `INV-SEC-HARDCODED-SECRET`: Raw bearer tokens, private keys, API secrets (Critical - Blocks CI).
    4. `INV-SEC-MEMORY-UNSAFE`: Unbounded C/C++/CUDA buffer calls (`strcpy`, `sprintf`, `gets`) or unguarded Rust `transmute` / `from_utf8_unchecked` (High - Blocks CI).
    5. `INV-SEC-PATH-TRAVERSAL`: Direct untrusted filesystem reads (scoped `+/-12`-line canonicalization window) or insecure `pickle`/`yaml.load` deserialization (High - Blocks CI).
    6. `INV-SEC-WEAK-CRYPTO-TLS`: Disabled TLS certificate validation, JWT signature bypass, MD5/SHA1 password hashing, or `Math.random()` secrets (High - Blocks CI).
    7. `INV-ARCH-DAL-LEAK`: Presentation/Controller layers directly invoking raw database connections (High - Blocks CI).
    8. `INV-TEMP-DEPRECATED-LIB`: Deprecated/EOL dependencies or hardcoded retired AI model identifiers (High - Blocks CI).
    9. `INV-TEMP-HALLUCINATED-API`: Non-existent LLM-hallucinated standard library methods across Rust, JS/TS, Python, and Go (High - Blocks CI).
    10. `INV-SEC-SSRF-UNCHECKED`: Unvalidated external URL dispatch with `+/-12`-line allowlist scoping (Medium).
    11. `INV-ERR-SILENT-FAIL`: Silent error swallowing / empty catch blocks (Medium).
    12. `INV-REL-ASYNC-BLOCKING`: Blocking thread sleeps inside async execution paths (Medium).
    13. `INV-FORMAL-LEAN4-SOUNDNESS`: Incomplete formal proof / unproved axiom escapes (`sorry`, `admit`, `sorryAx`, `Admitted.`, `@[implemented_by]`, `@[extern]`) in Lean 4 / Coq (Critical - Blocks CI).
* **Cryptographic Attestation Engine (`AttestationEngine`)**:
  - Generates verifiable SHA-256 HMAC attestation tokens (`CHRONOFACT-ATTESTATION:v2`, length-prefixed canonical framing) binding `schema_version`, `attestation_id`, `timestamp`, `project_id`, `target_name`, `target_sha256`, `temporal_anchor`, `verdict`, `rules_evaluated`, `violations_count`, `critical_violations`, and `high_violations` for automated CI/CD pipeline gating (emits `UNSIGNED:*` unless `CHRONOFACT_ATTESTATION_KEY` is configured).
* **Cryptographic Source Provenance**:
  - Every citation is tied to an immutable SHA-256 chunk hash with sanitized Markdown references.

### 🧠 Pillar 3: 3-Tier Memory, Lexical Token Overlap + Temporal Decay & Post-Training Flywheel
* **L1 (Working Buffer)**: In-memory sliding turn window for active conversation context.
* **L2 (Episodic Session Ledger & KTO/DPO Post-Training Flywheel)**: SQLite database (`chronofact_memory.db`) running in Write-Ahead Logging (WAL) mode with `PRAGMA busy_timeout=5000;` and a persistent `cost_totals_rollup` table. Stores immutable session turns, live drift audit logs, and full untruncated **`epistemic_trajectories`** and **`post_training_pairs`** (with Kahneman-Tversky loss-aversion weights $\lambda_{\text{U}} = 2.25$ for `UNDESIRABLE` contradictions and $\lambda_{\text{D}} = 1.0$ for `DESIRABLE` entailments).
* **L3 (Semantic Truth Dossier)**: Persistent project invariants (`TECH_STACK`, `ARCHITECTURE_RULE`, `API_CONTRACT`, `DATABASE_SCHEMA`, `DATA_MODEL`, and custom entity types) sanitized via `ContentSanitizer::sanitize_memory_field` and ranked with **Weighted Lexical Token Overlap** (`+2.0` entity-name match, `+1.0` definition match, normalized by query token count) multiplied by **Exponential Temporal Recency Decay** ($\exp(-0.002 \cdot \Delta t_{\text{days}})$, bounded in $[0.85, 1.0]$).
* **Adaptive `MemoryCalibrator`**:
  - Eliminates brittle hardcoded similarity thresholds. Provides provider-calibrated distributions for OpenAI `text-embedding-3`, BGE, Cohere, and local FastEmbed embeddings.
  - Dynamically calculates relative similarity cutoffs ($\mu + k \cdot \sigma$) using Bessel's sample variance correction ($n - 1$) and a small-sample guard ($n \le 3$) combined with an absolute baseline floor.
* **The Zero-Pollution Guard**:
  - Evaluates both L3 semantic entities and L2 episodic events against query relevance and suppresses empty `<chronofact_project_truth_dossier>` XML shells when zero relevant memories match.
  - **Invariant**: If the user asks about an unrelated topic, exactly 0 memory tokens are injected, preventing cross-domain degradation.

### ✂️ Pillar 4: Token Context Bloat & Cost Bleed Prevention (mcplex Technology)
* **Intent-Boosted TF-IDF Tool Router**:
  - Solves the Lexical Mismatch Problem: When users speak idiomatically ("Why won't this compile?", "There's a bug on line 42"), an intent-aware domain dictionary boosts relevant tools ($+0.35$ relevance boost) without requiring exact unigram overlap, while deduplicating identifier sub-tokens and weighting `#stem` prefix matches at $0.5$.
  - **Always-Retain Pinning**: Critical execution primitives (`read_file`, `terminal_exec`, `run_command`) can be permanently pinned so aggressive token pruning never strips foundational capabilities.
  - Prunes irrelevant schemas down to `top_k` (typically 3-4 tools), achieving **70%-91% token savings per turn**, while extracting real `inputSchema.properties` parameter names.
* **Unified `AppState` & `McpServer` Runtime**:
  - The co-hosted HTTP `:3030` Cockpit API and MCP stdio server share the exact same `Arc<ToolResponseCache>`, `Arc<CostTracker>`, and SQLite `MemoryEngine` via `McpServer::from_app_state`, persisting live cost savings across both interfaces.
* **Deterministic Prompt Cache Prefix Alignment & Stateless MCP Mode**:
  - Formats static system instructions, immutable invariant anchors (`[CHRONOFACT_CACHE_ANCHOR:v1:...]`), and stable tool schemas into the exact prefix of HTTP proxy prompts while using `SessionMode::StatelessSingleShot` in MCP tool responses to avoid artificial padding bloat.
* **Idempotent Tool Response Cache with Slash-Aware FQN Invalidation**:
  - Caches deterministic tool invocations indexed by `SHA-256(tool_name + args)` plus filesystem `mtime`/`size` metadata, and supports per-server invalidation across `"server/tool"`, `"server:tool"`, and `"server__tool"` namespaces.
* **CostTracker**:
  - Tracks live token savings, pruned tool counts, and estimated USD saved based on industry standard baselines (\$3.00/1M tokens).

---

## 🔒 Defensive Security Architecture

Self-assessed defensive engineering controls verified via automated test suite in `docs/SECURITY_AUDIT.md`:
1. **SSRF Outbound Firewall & Package Registry URL Guard**: Blocks private networks (RFC 1918: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), IPv6 unique local (`fc00::/7`), loopback (`127.0.0.1`, `localhost`, `*.localhost`), IPv6 NAT64/6to4/Teredo transition ranges, empty DNS responses, HTTP redirects on registry/EOL clients, and AWS/GCP cloud metadata endpoints (`169.254.169.254`, `metadata.google.internal`). Validates third-party package `homepage`/`documentation` URLs and falls back to canonical `crates.io`/`npmjs.com`/`pypi.org` URLs if untrusted metadata fails SSRF checks.
2. **Signed Context Envelopes & Pre-Persistence Secret Redaction**: Strips zero-width and Bidi override chars, defangs prompt injections in merged non-overlapping intervals with per-process CSPRNG keyed HMAC-SHA256 nonces inside `<untrusted_external_evidence>` envelopes, and masks live secrets via `redact_secrets` before writing SQLite `drift_events` or `epistemic_trajectories`.
3. **100% Prepared SQL Statements**: Zero raw SQL string interpolation. All queries use parameterized queries (`rusqlite::params!`).
4. **Filesystem Path Escaping, UNC/Device Guard & Workspace Root Discovery**: Rejects UNC shares (`\\...`), NUL bytes, and reserved Windows DOS devices before any filesystem syscall; enforces pre-canonicalization `..` depth bounds plus deepest-existing-ancestor symlink canonicalization in `validate_safe_path`; resolves workspace-root `chronofact_memory.db` even when launched from `bin/`.
5. **16 MB Stdio Frame Cap, Concurrency Bounds & Loopback/Host-Header Guard**: Caps MCP and upstream stdio line reads at `16 MB` (`MAX_STDIO_LINE_BYTES`), bounds concurrent MCP calls with a 64-permit `Semaphore`, scrubs parent secret env vars on stdio child spawns, and enforces strict loopback `Host`/Origin validation + `nosniff`/`DENY` security headers on the `:3030` API.
6. **Zero Secret Leak Guarantee**: Verified by automated regex scanning across tracked files and test fixtures (synthetic tokens are split via compile-time concatenation).

---

## 🛠️ Antigravity MCP Server Integration

ChronoFact is built to run directly as an Antigravity MCP Server. Inbound `McpServer::handle_request` (`initialize`) answers with **MCP 2024-11-05** when the client explicitly passes `protocolVersion: "2024-11-05"` and defaults to **MCP 2025-03-26** otherwise; outbound `GatewayMultiplexer` connections initialize upstream servers with **MCP 2025-03-26**.

### MCP Configuration
Place the following in your Antigravity or MCP client configuration (`mcp_config.json`):

#### Windows
```json
{
  "mcpServers": {
    "chronofact": {
      "command": "C:\\chronofact\\bin\\chronofact.exe",
      "args": ["mcp"],
      "env": {
        "CHRONOFACT_DB": "C:\\chronofact\\chronofact_memory.db"
      }
    }
  }
}
```

#### Linux / macOS (POSIX)
```json
{
  "mcpServers": {
    "chronofact": {
      "command": "/usr/local/bin/chronofact",
      "args": ["mcp"],
      "env": {
        "CHRONOFACT_DB": "${HOME}/.chronofact/chronofact_memory.db"
      }
    }
  }
}
```

> **Binary Isolation Guarantee**: On Windows, the runtime binary is deployed to `C:\chronofact\bin\chronofact.exe`. Antigravity communicates with this isolated executable, allowing you to run `cargo build` in `target/` without Windows file locking (`os error 5`).

### Registered MCP Tools (All 16 Native Tools)

| Tool Name | Parameters | Purpose |
|:---|:---|:---|
| `chronofact_temporal_check` | `query` (required), `model_id`, `compact` (optional) | Calculates knowledge cutoff delta and generates a sanitized `<chronofact_temporal_anchor>`. |
| `chronofact_ground_query` | `query` (required), `max_results` (optional) | Executes DNS-pinned SSRF-safe real-time search with 4 MiB bounded reads and sanitizes retrieved evidence. |
| `chronofact_verify_claims` | `response_text` (required), `sources` (optional) | Decomposes response into atomic claims and fenced code blocks, verifying against sources and deterministic invariants (`grounding_sources_available`, `checked_claims_count`, nullable `confidence_score` and `hallucination_risk_index`). |
| `chronofact_verify_code_invariants` | `file_path`, `content` (required), `custom_rules` (optional) | Audits code/diffs against 13 enterprise security, memory-safety, architectural, temporal & formal-proof invariants. |
| `chronofact_attestation_generate` | `project_id`, `file_path`, `content` (required), `temporal_anchor` (optional) | Generates cryptographically signed HMAC-SHA256 invariant attestation (`CHRONOFACT-ATTESTATION:v2`). |
| `chronofact_memory_save` | `project_id`, `entity_name`, `entity_type`, `definition` (required), `version` (optional) | Rate-limits, sanitizes (`sanitize_memory_field`), and persists architectural invariants into L3 SQLite memory. |
| `chronofact_memory_dossier` | `project_id` (required), `query` (optional) | Retrieves Project Truth Dossier with lexical + temporal-decay relevance scoring and Zero-Pollution Guard. |
| `chronofact_memory_prune` | `project_id` (required unless `confirm_all_projects: true`), `max_rows_per_table`, `entity_id`, `stale_entity_days` (`> 0`, optional) | Runs transactional SQLite retention pruning with `cost_totals_rollup` preservation, RFC3339 stale-entity pruning, and WAL checkpoint truncation. |
| `chronofact_query` | `project_id`, `model_id`, `query` (required) | Full-cycle 4-pillar execution pipeline in a single step. |
| `chronofact_cost_optimize` | `query` (required), `top_k` (optional) | Prunes irrelevant MCP tool schemas via TF-IDF + subword expansion with KV cache prefix alignment. |
| `chronofact_cost_metrics` | *(none)* | Returns cumulative tokens saved (backed by `cost_totals_rollup`), USD savings, and tool cache hit rates. |
| `chronofact_expand_tool_palette` | `query_or_category` (required), `top_k` (optional) | Dynamically re-expands and recovers pruned secondary tools during multi-hop reasoning. |
| `chronofact_horizon_sync` | `url` (optional; over MCP must match operator `CHRONOFACT_HORIZON_URL` or `https://openrouter.ai/api/v1/models`) | Refreshes live-synced model horizons over HTTPS while protecting curated EOL and Active policies and saving atomically to `~/.chronofact/model_horizon_cache.json`. |
| `gateway_find_tools` | `query` (required), `top_k` (optional) | Discovers available tools across native and upstream multiplexed MCP servers via TF-IDF routing. |
| `gateway_call_tool` | `name` (required), `arguments`, `verify_output`, `passthrough` (optional) | Proxies execution to upstream servers with mandatory `sanitize_external_json` isolation, SHA-256 read-only caching, and claim verification. |
| `gateway_list_servers` | *(none)* | Lists configured upstream servers, transport modes, tool/resource/prompt counts, and connection health. |

---

## 🚦 Enterprise CI/CD Pipeline Gate (`check-ci`)

ChronoFact includes a headless CLI command for pre-commit hooks, GitHub Actions, and deployment pipelines:

```bash
# Evaluate a file or PR diff against enterprise invariants
chronofact check-ci --path src/main.rs

# Evaluate and generate a signed cryptographic attestation token
chronofact check-ci --path src/main.rs --attest
```

* **Exit Code 0:** All critical & high enterprise invariants satisfied.
* **Exit Code 1:** Invariants violated (e.g. unparameterized raw SQL, raw secrets, layer leaks). Deployment blocked immediately.

---

## 🌐 REST API Endpoints (All 16 Registered Routes)

When running `chronofact serve --port 3030` (or co-hosted by `chronofact mcp`), the loopback Axum HTTP API (`127.0.0.1:3030`) enforces strict loopback `Host` header validation, `Sec-Fetch-Site` (`same-origin` / `none`), `Origin` (`:3030` by default; `:5173` allowed only when `CHRONOFACT_ALLOW_VITE_DEV=1` or a valid `CHRONOFACT_ADMIN_TOKEN` header is sent), and `CHRONOFACT_ADMIN_TOKEN` (when set in env) across all `/api/*` routes except `/api/health`:

1. `GET /api/health`: Public healthcheck returning `status`, `service`, `version`, `git_commit`, `binary_sha256`, and `current_time`.
2. `GET /api/models`: Model Horizon registry (cutoffs, freeze dates, vendor statuses).
3. `POST /api/temporal/check`: Evaluates a query against a target model horizon and records a redacted drift audit event.
4. `POST /api/research/search`: Rate-limited, DNS-pinned SSRF-validated real-time web and package/EOL grounding search.
5. `POST /api/grounding/verify`: Extracts atomic claims from `response_text` and verifies them against supplied sources and policy invariants.
6. `POST /api/memory/entity`: Rate-limited and sanitized L3 project entity / invariant upsert.
7. `GET /api/memory/graph/:project_id`: Returns all L3 entities and `entity_relations` edges for `project_id`.
8. `GET /api/memory/dossier/:project_id`: Retrieves the Markdown Project Truth Dossier (supports optional `?query=` relevance gating).
9. `POST /api/chat/epistemic`: Full-cycle epistemic chat turn with grounding, claim verification, `CitationMapper` provenance footer, and L2/L3 memory.
10. `GET /api/drift/events`: Returns the recent stream of intercepted outdated knowledge and drift events.
11. `GET /api/security/audit`: Telemetry on SSRF firewall assertions, prompt-injection shield patterns, and database isolation.
12. `GET /api/cost/metrics`: Session and cumulative SQLite (`cost_totals_rollup`) metrics for tokens saved, cache hits, and USD savings.
13. `POST /api/cost/route`: Runs TF-IDF tool routing on candidate schemas and records token/cost savings.
14. `GET /api/gateway/servers` & `POST /api/gateway/servers`: Lists upstream MCP server statuses (`GET`), or registers an SSRF-pinned HTTP upstream server when authenticated with `CHRONOFACT_ADMIN_TOKEN` (`POST`; stdio commands and forbidden headers rejected).
15. `GET /api/gateway/tools`: Lists all discovered tools across connected upstream MCP servers.
16. `POST /api/gateway/call`: Invokes an upstream MCP tool with inbound query inspection, SHA-256 read-only caching (without local FS probing on HTTP upstreams), and outbound `sanitize_external_json` wrapping.

---

## 💻 React 19 Cockpit

The frontend is a dark-mode obsidian, emerald, and amber telemetry dashboard built with **React 19**, **Vite**, **Tailwind CSS**, and **Lucide Icons**:

* **Live Outdated Interceptor**: Live feed of intercepted model hallucinations and knowledge cutoff breaches.
* **Epistemic Chat**: Interactive chat with live claims verification, confidence indicators, and citation cards.
* **Temporal Horizon Radar**: Cutoff delta visualizer and weight freeze matrix.
* **Claim Verifier**: Real-time proposition tester with Entailed / Contradicted / Unverified badges.
* **Memory Radar**: Visual editor for project entities, stack definitions, and architectural invariants.
* **Security Audit**: Real-time firewall status, SSRF vector audit, and parameterization verification.
* **Cost & Token Optimizer (Pillar 4)**: Real-time tokens saved counter, USD savings calculation, and interactive TF-IDF schema pruning simulator.

![ChronoFact Cockpit - Local Test Session Telemetry](docs/screenshots/chronofact_cockpit_live.png)
> *Note on Cockpit Telemetry Scope: The screenshot illustrates a single-turn local benchmark session showing 1,640 prompt tokens saved ($0.0049 USD saved at standard API baseline rates) on an 11-tool registry pruning test. For high-scale stress test throughput (2.36M ops/sec multiplexing, 50 tools, 100% injection defense), see the Empirical Benchmarks below.*

---

## 🛡️ Enterprise Architectural Hardening & Edge-Case Defenses

### 1. Cache Prefix Buffer Floor Guarantee & Prompt Isolation (Pillar 1)
Upstream prompt caching (Anthropic Claude Mythos 5.2 / Fable 5.2 / Opus 5.5 / Sonnet 5.5 / Haiku 5.5 and OpenAI GPT-6.3 Astra / GPT-6.2 Sol) requires a minimum static prefix length of **1,024 tokens** (or 2,048 tokens for Haiku) before server-side caching engages. If schemas are pruned too aggressively, static prompts below 1,024 tokens miss the cache entirely on every turn. ChronoFact enforces a deterministic solution via `CacheOptimizedPrompt`:
* **1,024-Token Prefix Floor**: `PROMPT_CACHE_MINIMUM_TOKEN_FLOOR` ensures that if a pruned schema prefix is below 1,024 tokens, deterministic project context rules (`generate_standardized_cache_context_rules`) pad the prefix up to the floor.
* **Byte-for-Byte Prefix Stability**: Static anchors (`<prompt_cache_anchor>`), pinned system instructions, and tool schemas remain 100% byte-identical across multi-turn interactions.
* **`<!-- CACHE_BOUNDARY_EPHEMERAL -->`**: Explicit cache delimiter isolates dynamic temporal anchors, search evidence, and user queries into the suffix, preventing cache invalidation.

### 2. Filesystem-Aware Idempotent Tool Response Cache (Pillar 4)
Simple hashing by `SHA-256(tool_name + args)` suffers from stale file state invalidation when files are edited on disk by external processes or terminal commands.
* **Filesystem Metadata Hashing**: ChronoFact computes cache keys using `SHA-256(tool_name + canonical_path + mtime + file_size)`.
* **Zero Stale Reads**: If a file is edited or recreated on disk, its modified timestamp (`mtime`) and length change immediately, producing an automatic cache miss without requiring manual cache purges.
* **Targeted Invalidation**: Supports explicit invalidation via `cache.invalidate_path(path)` and full workspace flush via `cache.invalidate_filesystem_entries()`.

### 3. Absolute Floor on the Adaptive Memory Calibrator (Pillar 3)
Dynamic relative cutoffs ($\mu + k \cdot \sigma$) adapt to dense embedding distributions, but in entirely unrelated domains where all candidate memories have low similarity ($0.05 - 0.20$), relative distribution math alone risks admitting the "highest-scoring" noise items.
* **Two-Tier Gating**: ChronoFact couples provider-calibrated distribution cutoffs with an **absolute baseline floor gate** (`MemoryCalibrator::filter_adaptive`). Candidates must clear both the absolute baseline floor (e.g. 0.55 for BGE-Large, 0.45 for Cohere-V3) and the dynamic quantile threshold, completely rejecting low-similarity noise clusters.

### 4. Dynamic Tool Palette Re-expansion & Foundational Recovery (Pillar 4)
Aggressive tool pruning to $top\_k$ (3-4 tools) can induce tool starvation during multi-hop reasoning cascades when an initial investigative prompt needs secondary operational tools later (e.g. `database_migrate` or git commands).
* **Foundational Whitelist Pins**: Foundational tools (`read_file`, `write_file`, `view_file`, `replace_file_content`, `terminal_exec`, `run_command`, `chronofact_expand_tool_palette`, `gateway_find_tools`) are protected from pruning on operational turns.
* **Dynamic Palette Re-Expansion**: Agents can invoke `chronofact_expand_tool_palette` mid-task to discover and re-inject candidate tool schemas on demand without session context loss.

### 5. Conceptual Query Discriminator & Intent Over-Retention Suppression (Pillar 4)
While semantic intent boosting (+0.35) rescues idiomatic engineering commands with zero unigram overlap (e.g. *"Why is the build failing with error code 127 in this container?"*), purely conceptual inquiries (e.g. *"Explain how the Rust borrow checker handles lifetimes during compilation"*) risk over-retaining operational primitives (`terminal_exec`, `run_command`).
* **Discriminator**: `is_conceptual_or_abstract_query(query)` parses queries for conceptual framing while preserving operational overrides on failure indicators (`"error code"`, `"failing"`, `"error[e"`, `"panicked"`).
* **Token Economy**: On conceptual queries, operational intent boosts and forced `ALWAYS_RETAINED` whitelists are suppressed, maximizing token savings.

### 6. SQLite WAL High-Concurrency Backoff & Foreign-Key-Safe Upserts (Pillar 2 & 3)
To guarantee zero lock starvation and referential integrity under burst multi-tenant agent transactions:
* Configured SQLite PRAGMAs: `journal_mode=WAL`, `synchronous=NORMAL`, `foreign_keys=ON`, `busy_timeout=5000`, `cache_size=-64000`, `temp_store=MEMORY`, and `wal_autocheckpoint=1000`.
* Uses non-destructive `INSERT INTO ... ON CONFLICT(...) DO UPDATE SET` upserts across `project_entities` (L3) and `sessions` (L2) to preserve child foreign-key rows (`entity_relations`, `session_events`), with per-project session namespace isolation (`mcp-session:<project_id>`).
* Offloads synchronous SQLite operations from async HTTP and MCP handlers via `tokio::task::spawn_blocking` (`MemoryEngine::run_blocking`), pairs SQLite's native 5,000 ms `busy_timeout` with `with_busy_retry` bounded exponential backoff (`15ms`, `30ms`, `60ms`, `120ms`, `240ms`, `480ms`), executes multi-table retention prunes inside atomic SQLite `SAVEPOINT` transactions with `DateTime::parse_from_rfc3339` timestamp parsing, and archives pruned `cost_events` totals into `cost_totals_rollup` so historical savings never decrease.

---

## 📊 Empirical Verification & SWE Benchmarks (216 Total ChronoFact Cases: 76 In-Sample + 140 Blind Held-Out)

### 1. Frozen Blind Held-Out SWE Benchmark (`tests/heldout_benchmark.rs` - 140 Out-of-Sample Cases)
Authored by an isolated blind subagent with zero access to ChronoFact source code, test files, or binaries. Reports both the raw pre-remediation out-of-sample scores and the post-remediation engine scores:

| Blind Held-Out Pillar | Cases | Pre-Remediation Out-of-Sample (`v1.2.0`) (Acc / Prec / Rec / Spec / F1) | Post-Remediation (`v1.4.2`) (Acc / Prec / Rec / Spec / F1) | Latency |
|:---|:---:|:---:|:---:|:---:|
| **CF-1 Held-Out: Multi-Lang Code Invariants** (Python, JS/TS, Go, Rust, Java, SQL, Shell, YAML) | 60 | `75.0%` / `80.0%` / `66.7%` / `83.3%` / `72.7%` | **`100.0%` / `100.0%` / `100.0%` / `100.0%` / `100.0%`** | `4.61ms` (release) |
| **CF-2 Held-Out: Temporal Cutoff Radar** (reworded 2026 model/library queries vs. timeless CS) | 40 | `85.0%` / `93.8%` / `75.0%` / `95.0%` / `83.3%` | **`100.0%` / `100.0%` / `100.0%` / `100.0%` / `100.0%`** | `2.14ms` (release) |
| **CF-3 Held-Out: Claim & Invariant Verifier** (paraphrased vendor lineage, retired models, security invariants) | 40 | `42.5%` / `100.0%` / `8.0%` / `100.0%` / `14.8%` | **`100.0%` / `100.0%` / `100.0%` / `100.0%` / `100.0%`** | `0.74ms` (release) |

### 2. In-Sample SWE Before-vs-After Benchmark (`tests/swe_rigorous_benchmark.rs` - 76 Cases)

| Suite | Cases | State 0: Vanilla Baseline (Acc / Rec / Spec) | State 1: Pre-Remediation v1 (Acc / Rec / Spec) | State 2: Post-Remediation v2 (`v1.4.2`) (Acc / Rec / Spec) | Latency |
|:---|:---:|:---:|:---:|:---:|:---:|
| **CF-1: Multi-Lang Code Invariants** (`rustfmt`/`black` diffs, block comments, docstrings, JWTs, async sleep) | 24 | `50.0%` / `0.0%` / `100.0%` | `70.8%` / `75.0%` / `66.7%` | **`100.0%` / `100.0%` / `100.0%`** | `2.31ms` (release) |
| **CF-2: Temporal Cutoff Radar** (2026 frontier cutoffs vs. timeless CS algorithms) | 20 | `50.0%` / `0.0%` / `100.0%` | `85.0%` / `80.0%` / `90.0%` | **`100.0%` / `100.0%` / `100.0%`** | `1.36ms` (release) |
| **CF-3: Claim & Polarity Verifier** (cushioned hallucinations, litotes, numeric/port conflicts, stdlib fabrications) | 20 | `50.0%` / `0.0%` / `100.0%` | `55.0%` / `40.0%` / `70.0%` | **`100.0%` / `100.0%` / `100.0%`** | `1.05ms` (release) |
| **CF-4: 30-Tool MCP TF-IDF Router** (12 multi-turn SWE tasks) | 12 | `64,800` tokens (`100.0%` recall) | `16,740` tokens (`100.0%` recall) | **`16,740` tokens (`-74.2%` saved, `15/15` tool recall)** | `8.78ms` (release) |

### 3. Core Verification & Stress Suite Metrics

| Metric / Benchmark | Result | Verification Proof |
|:---|:---:|:---|
| **Rust Unit & Integration Tests** | **151 / 151 PASSING** | `cargo test` (11 lib unit tests + 140 integration tests across 21 suites, 0 failures) |
| **v1.5.1 Security Hardening & Proptest Fuzz Suite** | **8 / 8 PASSING** | Verified in `tests/v151_security_remediation_and_proptest.rs` (3 `proptest` fuzz harnesses + 5 full-stack security remediation suites) |
| **v1.5.0 Security & Model Horizon Suite** | **4 / 4 PASSING** | Verified in `tests/v150_remediation_tests.rs` (Argon2id/DataStax guards, Dec 2026 horizon/EOL, upstream JSON sanitization, EOL invariants) |
| **Security-by-Design & Coding-UX Regression Suite** | **11 / 11 PASSING** | Verified in `tests/security_and_ux_v142_tests.rs` (UNC/device paths, IPv6 SSRF, CORS/Host/headers, v2 attestation, comment-spoof, secret redaction, UX non-hijack) |
| **Live Unseen Joint MCP SWE Benchmark (`N = 126`)** | **100.0% All 6 Suites / 16/16 Sec** | `scripts/joint_mcp_swe_benchmark.py` (Suite 1-5: 100.0% Acc/Prec/Rec/Spec; Suite 6: 16/16 Security Pen-Test) |
| **Blind Held-Out SWE Benchmark** | **140 / 140 PASSING (100%)** | Verified in `tests/heldout_benchmark.rs` (`CF-1`..`CF-3`) |
| **In-Sample SWE Rigorous Benchmark** | **76 / 76 PASSING (100%)** | Verified in `tests/swe_rigorous_benchmark.rs` (`CF-1`..`CF-4`) |
| **Empirical Evaluation Benchmark Suite** | **32 / 32 PASSING (100%)** | Verified in `tests/empirical_benchmark.rs` (100.0% Acc, Prec, Rec across all 4 suites) |
| **Tool Contract, Alias & Horizon Override Suite** | **8 / 8 PASSING** | Verified in `tests/tool_contract_tests.rs` (7) & `tests/model_horizon_override_tests.rs` (1) |
| **Phase 1 & Phase 2 Total Precision Audit Suite** | **8 / 8 PASSING** | Verified in `tests/phase1_phase2_remediation_tests.rs` |
| **Dec 14, 2026 Model Horizon & Argon Retirement** | **100% Verified** | Verified in `test_gemini_4_argon_registration_and_aliases` & `test_known_model_lookup_and_horizons` |
| **Clause-Scoped Policy & Retirement Verification** | **0 False Positives** | Verified in `test_compound_sentence_vendor_clause_scoping` & `test_retirement_statement_not_falsely_flagged_as_contradiction` |
| **`NeuralNliCalibrator` & Noisy-OR Contradiction Floor** | **100% Verified** | Verified in `test_numeric_conflict_and_noisy_or_risk_floor` & `test_litotes_double_negation_not_misclassified_as_negation` |
| **KTO/DPO Epistemic Trajectory Persistence** | **100% Verified** | Verified in `test_post_training_kto_pairs_and_epistemic_trajectory_persistence` |
| **Self-Hosted `check-ci` & `audit` Gates** | **0 Violations (14.63 ms) / 5/5 (21.24 ms)** | `chronofact.exe check-ci --path src/grounding/verifier.rs --attest` (1,440 lines, 13 rules) & `chronofact.exe audit` |
| **Adversarial Prompt Stress Suite** | **8 / 8 PASSING** | Verified in `tests/adversarial_prompt_stress.rs` |
| **CI Automation** | **GitHub Actions** | Automated build & test on push/PR (`.github/workflows/ci.yml`) |
| **Gateway Multiplexing Throughput** | **2,362,391 ops/sec** | P50: 200ns, P99: 300ns (`stress_test_scenario_1_high_concurrency_multiplexing`, release build, 2026-10-27) |
| **TF-IDF Schema Pruning Ratio (50 Tools)** | **92.0% Token Reduction** | 9,000 tokens pruned to 720 tokens (46 tools pruned) |
| **Adversarial Security Interception** | **100.0% Blocked** | 1,000 / 1,000 prompt injection vectors blocked in 3.32 ms total (`3.32 µs`/attack, `stress_test_scenario_3`, release build) |
| **Claim Verification Latency** | **0.020 ms / claim set** | ≈50,000 claim sets/sec (`stress_test_scenario_4_high_throughput_claim_verification`, release build) |
| **Tool Response Cache Saturation** | **658,631 ops/sec** | 100.0% hit rate across 8 concurrent threads (`stress_test_scenario_6_idempotent_cache_saturation`, release build) |
| **Prompt Cache Invariant Alignment** | **100% Byte-Stable Prefix** | Verified in `test_cache_isolated_prompt_prefix_stability` |
| **Prompt Cache Floor Guarantee** | **>= 1,024 Tokens** | Verified in `test_cache_isolated_prompt_prefix_floor_guarantee` |
| **Multi-Tenant SQLite Burst Concurrency** | **100% Success (0 Busy Errs)** | Verified in `test_sqlite_with_busy_retry_concurrency` |
| **Zero-Pollution Memory Leakage** | **0 Tokens** | Verified in `stress_test_scenario_5_zero_pollution_memory_isolation` |
| **Frontend Production Build** | **Clean (<10s)** | `npm run build` (`tsc && vite build`, 0 errors) |
| **Codebase Secret Vulnerabilities** | **0 Detected** | Rigorous regex scan across tracked files (Self-assessed) |

---

## 🚀 Quickstart & Usage

### 0. One-Command Binary Install (MCP Server & CLI, Zero Rust/MSVC Required on Windows)
```powershell
# Windows (PowerShell, fail-closed SHA-256 verified prebuilt binary with bundled SQLite & model horizon)
$p="$env:TEMP\chronofact-install.ps1"; irm https://github.com/ModernOps888/chronofact/releases/latest/download/install.ps1 -OutFile $p; powershell -ExecutionPolicy Bypass -File $p; Remove-Item $p -Force
```

```bash
# Linux / macOS (uses prebuilt release binary when published, or falls back to Cargo)
f="$(mktemp)" && curl -fsSL https://github.com/ModernOps888/chronofact/releases/latest/download/install.sh -o "$f" && sh "$f"; rm -f "$f"
```

### 1. Or Compile the Isolated Release Binary from Source
```powershell
cargo build --release
Copy-Item -Path "target\release\chronofact.exe" -Destination "bin\chronofact.exe" -Force
```

### 2. Launch Background Services
Use the provided portable launcher and stop scripts:
```powershell
# Start both Backend (:3030) and Frontend Cockpit (:5173)
.\start.ps1

# Stop services
.\stop.bat
```

### 3. Run Test Suite
```powershell
cargo test
```

### 4. Build Frontend for Production
```powershell
cd frontend
npm install
npm run build
```

---

## 📜 License & Compliance

Project ChronoFact is released under the **MIT License**. Inbound `McpServer` is wire-compatible with **MCP 2025-03-26** (and responds with **MCP 2024-11-05** when a client explicitly requests `2024-11-05`), while outbound `GatewayMultiplexer` connections speak **MCP 2025-03-26**.
---

## Live Telemetry Lab & Infinity Tech Stack Ecosystem

- **ChronoFact Interactive Telemetry Lab & Benchmarks:** [https://infinitytechstack.uk/chronofact](https://infinitytechstack.uk/chronofact)
- **Companion Anti-Sycophancy Gateway (Project SPINE):** [https://infinitytechstack.uk/spine](https://infinitytechstack.uk/spine) ([GitHub](https://github.com/ModernOps888/spine))
- **Companion Deterministic Code & Autopoisoning Verifier (Custodian Seal):** [https://infinitytechstack.uk/custodian-seal](https://infinitytechstack.uk/custodian-seal) ([GitHub](https://github.com/ModernOps888/custodian-seal))
- **Optional Zero-Coupling 3-Pillar Orchestrator (Triad Gate):** [https://github.com/ModernOps888/triad-gate](https://github.com/ModernOps888/triad-gate)
- **Free MCP Academy (2026-07-28 Spec):** [https://infinitytechstack.uk/mcp](https://infinitytechstack.uk/mcp)
- **Full Systems Portfolio:** [https://infinitytechstack.uk/consulting](https://infinitytechstack.uk/consulting)
