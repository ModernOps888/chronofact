//! Configurable Model Horizon Registry & Calibration Policy Engine
//!
//! # Epistemic Policy Disclosure
//! The model records seeded by default represent configurable policy templates,
//! simulation baselines, and historical calibration horizons. They are explicitly
//! NOT dogmatic or unverifiable absolute ground truth.
//!
//! In production agent deployments, model cutoffs and freeze dates are dynamic.
//! Teams should supply their own organizationally vetted policy configurations
//! (via API or external config). This built-in registry serves as an extensible
//! calibration reference for calculating knowledge lag deltas and injecting
//! `<chronofact_temporal_anchor>` system guidance.

use chrono::NaiveDate;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime};

/// Built-in model horizon policy data, embedded at compile time.
pub const EMBEDDED_MODEL_HORIZON_JSON: &str = include_str!("../../data/model_horizon.json");

/// Environment variable naming a JSON file (same schema as `data/model_horizon.json`) that
/// replaces the embedded seed data at runtime.
pub const MODEL_HORIZON_ENV_VAR: &str = "CHRONOFACT_MODEL_HORIZON";

/// Optional remote URL for automated horizon refresh (native ChronoFact JSON or OpenRouter `/api/v1/models`).
pub const HORIZON_URL_ENV_VAR: &str = "CHRONOFACT_HORIZON_URL";

/// Opt-in flag (`1` / `true`) to enable non-blocking background horizon sync on startup.
pub const HORIZON_AUTO_SYNC_ENV_VAR: &str = "CHRONOFACT_HORIZON_AUTO_SYNC";

/// Optional cache file override for synced horizon snapshots.
pub const HORIZON_CACHE_ENV_VAR: &str = "CHRONOFACT_HORIZON_CACHE_PATH";

/// Default public catalog endpoint for live frontier model discovery (no API key required).
pub const DEFAULT_HORIZON_SYNC_URL: &str = "https://openrouter.ai/api/v1/models";

/// Maximum accepted remote horizon payload size (6 MiB; prevents OOM DoS).
const MAX_REMOTE_HORIZON_BYTES: usize = 6 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HorizonSyncResult {
    pub source_url: String,
    pub format_detected: String,
    pub models_added: usize,
    pub models_updated: usize,
    pub total_models: usize,
    pub cache_path: Option<String>,
    pub synced_at: String,
}

#[derive(Debug, Deserialize)]
struct OpenRouterModelsResponse {
    data: Vec<OpenRouterModelItem>,
}

#[derive(Debug, Deserialize)]
struct OpenRouterModelItem {
    id: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    created: Option<i64>,
}

/// Resolves the cross-platform persistent horizon cache path (`~/.chronofact/model_horizon_cache.json`).
pub fn default_horizon_cache_path() -> PathBuf {
    if let Ok(custom) = std::env::var(HORIZON_CACHE_ENV_VAR) {
        if !custom.trim().is_empty() {
            return PathBuf::from(custom.trim());
        }
    }
    let base = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    base.join(".chronofact").join("model_horizon_cache.json")
}

/// One model record in the horizon data file: the `ModelHorizon` fields plus lookup aliases.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelHorizonEntry {
    #[serde(flatten)]
    pub horizon: ModelHorizon,
    #[serde(default)]
    pub aliases: Vec<String>,
}

/// Top-level schema of the model horizon data file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelHorizonData {
    #[serde(default)]
    pub schema_version: u32,
    #[serde(default)]
    pub description: String,
    pub models: Vec<ModelHorizonEntry>,
}

/// Where the seed data of a registry came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HorizonDataSource {
    Embedded,
    Override(String),
}

impl ModelHorizonData {
    pub fn parse(json_str: &str) -> Result<Self, String> {
        let data: ModelHorizonData = serde_json::from_str(json_str)
            .map_err(|e| format!("Failed to parse model horizon data: {}", e))?;
        if data.models.is_empty() {
            return Err("Model horizon data contains no models".to_string());
        }
        Ok(data)
    }

    pub fn embedded() -> Self {
        Self::parse(EMBEDDED_MODEL_HORIZON_JSON)
            .expect("embedded data/model_horizon.json must be valid (checked by tests)")
    }

    /// Loads the override file at `path` if given and valid; otherwise logs a warning (when a path
    /// was given) and returns the embedded data. Never panics on a bad override.
    pub fn load_with_override(path: Option<&str>) -> (Self, HorizonDataSource) {
        let Some(path) = path.map(str::trim).filter(|p| !p.is_empty()) else {
            return (Self::embedded(), HorizonDataSource::Embedded);
        };
        match std::fs::read_to_string(path)
            .map_err(|e| format!("Failed to read '{}': {}", path, e))
            .and_then(|content| Self::parse(&content))
        {
            Ok(data) => (data, HorizonDataSource::Override(path.to_string())),
            Err(e) => {
                tracing::warn!(
                    "{}={} is invalid ({}); falling back to embedded model horizon data",
                    MODEL_HORIZON_ENV_VAR,
                    path,
                    e
                );
                (Self::embedded(), HorizonDataSource::Embedded)
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelHorizon {
    pub model_id: String,
    pub display_name: String,
    pub vendor: String,
    pub public_release_date: NaiveDate,
    pub estimated_training_freeze: NaiveDate,
    pub official_knowledge_cutoff: NaiveDate,
    pub is_frontier: bool,
    pub status: String,
    pub notes: String,
}

pub struct ModelRegistry {
    models: RwLock<HashMap<String, ModelHorizon>>,
}

impl Default for ModelRegistry {
    fn default() -> Self {
        Self::new()
    }
}

fn is_curated_lifecycle_status(status: &str) -> bool {
    let lower = status.to_ascii_lowercase();
    lower.contains("retired") || lower.contains("eol") || lower.contains("retiring") || lower.contains("superseded")
}

fn map_openrouter_vendor(prefix: &str) -> Option<&'static str> {
    match prefix {
        "openai" => Some("OpenAI"),
        "anthropic" => Some("Anthropic"),
        "google" => Some("Google DeepMind"),
        "x-ai" => Some("xAI"),
        "deepseek" => Some("DeepSeek"),
        "meta-llama" => Some("Meta"),
        _ => None,
    }
}

impl ModelHorizonData {
    /// Parses either ChronoFact's native `model_horizon.json` format OR OpenRouter's live public
    /// `/api/v1/models` catalog into normalized `ModelHorizonEntry` records.
    pub fn parse_live_catalog_payload(
        json_str: &str,
        today: NaiveDate,
    ) -> Result<(Vec<ModelHorizonEntry>, &'static str), String> {
        if let Ok(native) = Self::parse(json_str) {
            return Ok((native.models, "native_model_horizon"));
        }

        let or_resp: OpenRouterModelsResponse = serde_json::from_str(json_str)
            .map_err(|e| format!("Unrecognized horizon feed schema (expected native ModelHorizonData or OpenRouter /api/v1/models): {}", e))?;

        let min_date = NaiveDate::from_ymd_opt(2024, 1, 1).unwrap_or(today);
        let mut entries = Vec::new();
        for item in or_resp.data {
            let Some((prefix, bare)) = item.id.split_once('/') else {
                continue;
            };
            let Some(vendor) = map_openrouter_vendor(prefix) else {
                continue;
            };
            // Skip free/preview/beta variant suffixes that bloat aliases
            if bare.contains(":free") || bare.contains(":extended") || bare.contains(":nitro") || bare.contains(":floor") {
                continue;
            }
            let release_date = item
                .created
                .and_then(|ts| chrono::DateTime::from_timestamp(ts, 0))
                .map(|dt| dt.date_naive())
                .filter(|d| *d >= min_date && *d <= today + chrono::Duration::days(7))
                .unwrap_or(today);
            let cutoff = release_date
                .checked_sub_signed(chrono::Duration::days(60))
                .unwrap_or(release_date);
            let freeze = release_date
                .checked_sub_signed(chrono::Duration::days(90))
                .unwrap_or(cutoff);
            let norm_id = bare.to_lowercase().replace(':', "-");
            let display = item.name.unwrap_or_else(|| item.id.clone());
            let mut aliases = vec![item.id.to_lowercase()];
            if bare.to_lowercase() != norm_id {
                aliases.push(bare.to_lowercase());
            }
            let days_old = (today - release_date).num_days();
            entries.push(ModelHorizonEntry {
                horizon: ModelHorizon {
                    model_id: norm_id,
                    display_name: display,
                    vendor: vendor.to_string(),
                    public_release_date: release_date,
                    estimated_training_freeze: freeze,
                    official_knowledge_cutoff: cutoff,
                    is_frontier: days_old <= 365,
                    status: "Active (Live Synced)".to_string(),
                    notes: format!("Auto-synced from live model catalog on {}", today),
                },
                aliases,
            });
        }

        if entries.is_empty() {
            return Err("Live catalog contained 0 recognized frontier vendor models".to_string());
        }

        Ok((entries, "openrouter_models_api"))
    }
}

impl ModelRegistry {
    /// Builds the registry from the embedded `data/model_horizon.json`, or from the file named by
    /// `CHRONOFACT_MODEL_HORIZON` when set and valid, merges any valid cached live sync snapshot
    /// (`~/.chronofact/model_horizon_cache.json`), then applies merge-style overrides.
    pub fn new() -> Self {
        let override_path = std::env::var(MODEL_HORIZON_ENV_VAR).ok();
        let has_explicit_override = override_path
            .as_deref()
            .map(|p| !p.trim().is_empty())
            .unwrap_or(false);
        let (data, _source) = ModelHorizonData::load_with_override(override_path.as_deref());
        let registry = Self::from_data(data);
        if !has_explicit_override {
            let cache_path = default_horizon_cache_path();
            if let Ok(meta) = std::fs::symlink_metadata(&cache_path) {
                if !meta.file_type().is_symlink() && meta.is_file() && meta.len() <= MAX_REMOTE_HORIZON_BYTES as u64 {
                    if let Ok(content) = std::fs::read_to_string(&cache_path) {
                        if let Ok(cached) = ModelHorizonData::parse(&content) {
                            let _ = registry.merge_entries(cached.models, true);
                        }
                    }
                }
            }
        }
        registry
    }

    /// Builds a registry from explicit horizon data, then applies the merge-style overrides.
    pub fn from_data(data: ModelHorizonData) -> Self {
        let mut registry = Self {
            models: RwLock::new(HashMap::new()),
        };
        registry.seed_from_data(data);
        registry.load_environmental_overrides();
        registry
    }

    fn seed_from_data(&mut self, data: ModelHorizonData) {
        let mut map = self.models.write().unwrap_or_else(|e| e.into_inner());
        for entry in data.models {
            let m = entry.horizon;
            map.insert(m.model_id.to_lowercase(), m.clone());
            for alias in entry.aliases {
                let norm_alias = alias.to_lowercase().trim().replace(' ', "-");
                map.insert(norm_alias, m.clone());
            }
        }
    }

    /// Merges live-synced or cached model entries into the running registry without restarting.
    /// When `preserve_curated_eol` is true (e.g. generic catalog feeds), curated Retired/EOL/Retiring
    /// policies are never clobbered back to Active.
    pub fn merge_entries(
        &self,
        entries: Vec<ModelHorizonEntry>,
        preserve_curated_eol: bool,
    ) -> (usize, usize) {
        let mut map = self.models.write().unwrap_or_else(|e| e.into_inner());
        let mut added = 0usize;
        let mut updated = 0usize;

        for entry in entries {
            let m = entry.horizon;
            let primary_key = m.model_id.to_lowercase();
            let existing = map.get(&primary_key).cloned();

            if let Some(ref prev) = existing {
                if preserve_curated_eol && is_curated_lifecycle_status(&prev.status) {
                    continue;
                }
                if preserve_curated_eol
                    && m.status.contains("Live Synced")
                    && !prev.status.contains("Live Synced")
                {
                    // Keep richer curated active metadata, only register any new aliases
                    for alias in entry.aliases {
                        let norm = alias.to_lowercase().trim().replace(' ', "-");
                        map.entry(norm).or_insert_with(|| prev.clone());
                    }
                    continue;
                }
                updated += 1;
            } else {
                added += 1;
            }

            map.insert(primary_key, m.clone());
            for alias in entry.aliases {
                let norm = alias.to_lowercase().trim().replace(' ', "-");
                if let Some(prev_alias) = map.get(&norm) {
                    if preserve_curated_eol && is_curated_lifecycle_status(&prev_alias.status) {
                        continue;
                    }
                }
                map.insert(norm, m.clone());
            }
        }

        (added, updated)
    }

    /// Persists the current deduplicated registry snapshot atomically (refuses symlinks, 0o600 on Unix).
    pub fn save_cache_atomic(&self, cache_path: &Path) -> Result<(), String> {
        if let Some(parent) = cache_path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("Failed creating horizon cache directory: {}", e))?;
        }
        if let Ok(meta) = std::fs::symlink_metadata(cache_path) {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "Refusing to write horizon cache through symlink: {}",
                    cache_path.display()
                ));
            }
        }
        let entries: Vec<ModelHorizonEntry> = self
            .list_models()
            .into_iter()
            .map(|h| ModelHorizonEntry {
                horizon: h,
                aliases: Vec::new(),
            })
            .collect();
        let snapshot = ModelHorizonData {
            schema_version: 2,
            description: "ChronoFact synced model horizon cache (auto-generated)".to_string(),
            models: entries,
        };
        let body = serde_json::to_string_pretty(&snapshot)
            .map_err(|e| format!("Failed serializing horizon cache: {}", e))?;

        let tmp_path = cache_path.with_extension(format!(
            "tmp.{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        {
            use std::io::Write;
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut f = opts
                .open(&tmp_path)
                .map_err(|e| format!("Failed creating temp cache file: {}", e))?;
            f.write_all(body.as_bytes())
                .map_err(|e| format!("Failed writing temp cache file: {}", e))?;
            f.flush()
                .map_err(|e| format!("Failed flushing temp cache file: {}", e))?;
        }
        if cache_path.exists() {
            let _ = std::fs::remove_file(cache_path);
        }
        std::fs::rename(&tmp_path, cache_path)
            .map_err(|e| format!("Failed committing atomic horizon cache: {}", e))
    }

    /// Fetches, SSRF-validates, parses, live-merges, and atomically caches model horizon metadata.
    pub async fn sync_from_url(
        &self,
        url: &str,
        cache_path: Option<&Path>,
    ) -> Result<HorizonSyncResult, String> {
        let trimmed = url.trim();
        crate::SecurityValidator::validate_outbound_url(trimmed)
            .map_err(|e| format!("SSRF firewall blocked horizon sync URL '{}': {}", trimmed, e))?;

        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(12))
            .connect_timeout(Duration::from_secs(6))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent("ChronoFact/1.5.1 (HorizonSync)")
            .build()
            .map_err(|e| format!("Failed building HTTP client: {}", e))?;

        let resp = client
            .get(trimmed)
            .send()
            .await
            .map_err(|e| format!("Horizon sync request failed: {}", e))?;

        if !resp.status().is_success() {
            return Err(format!("Horizon sync returned HTTP {}", resp.status()));
        }

        if let Some(cl) = resp.content_length() {
            if cl as usize > MAX_REMOTE_HORIZON_BYTES {
                return Err(format!(
                    "Horizon payload too large ({} bytes > {} byte limit)",
                    cl, MAX_REMOTE_HORIZON_BYTES
                ));
            }
        }

        let bytes = resp
            .bytes()
            .await
            .map_err(|e| format!("Failed reading horizon response body: {}", e))?;
        if bytes.len() > MAX_REMOTE_HORIZON_BYTES {
            return Err(format!(
                "Horizon payload exceeded {} byte cap",
                MAX_REMOTE_HORIZON_BYTES
            ));
        }

        let text = std::str::from_utf8(&bytes)
            .map_err(|_| "Horizon response was not valid UTF-8".to_string())?;
        let today = chrono::Utc::now().naive_utc().date();
        let (entries, format_detected) = ModelHorizonData::parse_live_catalog_payload(text, today)?;
        let preserve_curated_eol = format_detected != "native_model_horizon";
        let (models_added, models_updated) = self.merge_entries(entries, preserve_curated_eol);

        let persisted_path = if let Some(p) = cache_path {
            self.save_cache_atomic(p)?;
            Some(p.to_string_lossy().to_string())
        } else {
            None
        };

        Ok(HorizonSyncResult {
            source_url: trimmed.to_string(),
            format_detected: format_detected.to_string(),
            models_added,
            models_updated,
            total_models: self.list_models().len(),
            cache_path: persisted_path,
            synced_at: chrono::Utc::now().to_rfc3339(),
        })
    }

    /// Opt-in non-blocking background refresh on startup when `CHRONOFACT_HORIZON_URL` is set
    /// or `CHRONOFACT_HORIZON_AUTO_SYNC=1`, skipped silently if the local cache is fresher than TTL.
    pub fn maybe_spawn_auto_refresh(registry: Arc<Self>) {
        let env_url = std::env::var(HORIZON_URL_ENV_VAR)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let auto_enabled = std::env::var(HORIZON_AUTO_SYNC_ENV_VAR)
            .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
            .unwrap_or(false);

        let Some(target_url) = env_url.or_else(|| {
            if auto_enabled {
                Some(DEFAULT_HORIZON_SYNC_URL.to_string())
            } else {
                None
            }
        }) else {
            return;
        };

        let ttl_hours: u64 = std::env::var("CHRONOFACT_HORIZON_TTL_HOURS")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(24)
            .clamp(1, 720);
        let cache_path = default_horizon_cache_path();

        if let Ok(meta) = std::fs::metadata(&cache_path) {
            if let Ok(modified) = meta.modified() {
                if let Ok(age) = SystemTime::now().duration_since(modified) {
                    if age < Duration::from_secs(ttl_hours * 3600) {
                        tracing::debug!(
                            "Horizon cache fresh (age {:?} < {}h); skipping startup sync",
                            age,
                            ttl_hours
                        );
                        return;
                    }
                }
            }
        }

        tokio::spawn(async move {
            match registry.sync_from_url(&target_url, Some(&cache_path)).await {
                Ok(res) => tracing::info!(
                    "Auto-synced model horizon from {} ({}): +{} added, {} updated (total {})",
                    res.source_url,
                    res.format_detected,
                    res.models_added,
                    res.models_updated,
                    res.total_models
                ),
                Err(e) => tracing::warn!("Background horizon auto-sync skipped: {}", e),
            }
        });
    }

    pub fn lookup(&self, model_id: &str) -> ModelHorizon {
        let key = model_id.to_lowercase().trim().replace(' ', "-");
        let map = self.models.read().unwrap_or_else(|e| e.into_inner());

        // 1. Direct exact match
        if let Some(m) = map.get(&key) {
            return m.clone();
        }

        // 2. Normalized alphanumeric match
        let clean_key: String = key.chars().filter(|c| c.is_alphanumeric()).collect();
        let mut candidates: Vec<(&String, &ModelHorizon)> = map.iter().collect();
        candidates.sort_by_key(|(k, _)| *k);

        for (k, v) in &candidates {
            let clean_k: String = k.chars().filter(|c| c.is_alphanumeric()).collect();
            if clean_key == clean_k {
                return (*v).clone();
            }
        }

        // 3. Fallback deterministic substring match (prioritize longest matching model key;
        //    require clean_k.len() >= 4 so 2-char keys like "o1"/"o3" never false-match "nemo12b" or "pro1")
        let mut best_match: Option<&ModelHorizon> = None;
        let mut best_len = 0;
        for (k, v) in &candidates {
            let clean_k: String = k.chars().filter(|c| c.is_alphanumeric()).collect();
            if clean_k.len() >= 4 && clean_key.contains(&clean_k) && clean_k.len() > best_len {
                best_len = clean_k.len();
                best_match = Some(v);
            }
        }
        if let Some(m) = best_match {
            return (*m).clone();
        }

        // 4. Reverse contains (only if clean_key has sufficient specificity >= 5 chars)
        if clean_key.len() >= 5 {
            for (k, v) in &candidates {
                let clean_k: String = k.chars().filter(|c| c.is_alphanumeric()).collect();
                if clean_k.contains(&clean_key) {
                    return (*v).clone();
                }
            }
        }

        // Generic fallback model with conservative 6-month historical freeze
        let now = chrono::Utc::now().naive_utc().date();
        let estimated_cutoff = now
            .checked_sub_signed(chrono::Duration::days(180))
            .unwrap_or(now);
        let estimated_freeze = now
            .checked_sub_signed(chrono::Duration::days(270))
            .unwrap_or(now);

        ModelHorizon {
            model_id: model_id.to_string(),
            display_name: format!("Generic Model ({})", model_id),
            vendor: "Unknown/Generic".to_string(),
            public_release_date: now,
            estimated_training_freeze: estimated_freeze,
            official_knowledge_cutoff: estimated_cutoff,
            is_frontier: false,
            status: "Unregistered (Fallback)".to_string(),
            notes: "Dynamically estimated 6-9 month knowledge lag baseline".to_string(),
        }
    }

    pub fn list_models(&self) -> Vec<ModelHorizon> {
        let map = self.models.read().unwrap_or_else(|e| e.into_inner());
        let mut seen = std::collections::HashSet::new();
        let mut list: Vec<ModelHorizon> = Vec::new();

        for m in map.values() {
            if seen.insert(m.model_id.clone()) {
                list.push(m.clone());
            }
        }
        list.sort_by(|a, b| b.public_release_date.cmp(&a.public_release_date));
        list
    }

    /// Dynamically registers or updates a model horizon policy.
    /// This allows users and teams to configure their own custom models and cutoffs.
    pub fn register_model(&mut self, horizon: ModelHorizon) {
        let key = horizon.model_id.to_lowercase();
        let mut map = self.models.write().unwrap_or_else(|e| e.into_inner());
        map.insert(key, horizon);
    }

    /// Checks for environment variable overrides or local configuration files to prevent cutoff drift.
    pub fn load_environmental_overrides(&mut self) {
        // 1. Check CHRONOFACT_MODELS_OVERRIDE / CHRONOFACT_MODELS_CONFIG / CHRONOFACT_MODELS_JSON
        for env_key in &["CHRONOFACT_MODELS_OVERRIDE", "CHRONOFACT_MODELS_CONFIG", "CHRONOFACT_MODELS_JSON"] {
            if let Ok(env_val) = std::env::var(env_key) {
                let trimmed = env_val.trim();
                if trimmed.starts_with('[') || trimmed.starts_with('{') {
                    let _ = self.load_from_json(trimmed);
                } else if std::path::Path::new(trimmed).exists() {
                    let _ = self.load_from_file(trimmed);
                }
            }
        }

        // 2. Check local fallback configuration files
        for fallback_path in &["chronofact_models.json", "config/models_override.json", "../config/models_override.json"] {
            if std::path::Path::new(fallback_path).exists() {
                let _ = self.load_from_file(fallback_path);
                break;
            }
        }
    }

    /// Dynamically loads model horizons from a JSON array string.
    pub fn load_from_json(&mut self, json_str: &str) -> Result<usize, String> {
        let parsed: Vec<ModelHorizon> = serde_json::from_str(json_str)
            .map_err(|e| format!("Failed to parse models JSON: {}", e))?;
        let count = parsed.len();
        for m in parsed {
            self.register_model(m);
        }
        Ok(count)
    }

    /// Dynamically loads model horizons from a local JSON file.
    pub fn load_from_file(&mut self, path: &str) -> Result<usize, String> {
        let content = std::fs::read_to_string(path)
            .map_err(|e| format!("Failed to read models file at '{}': {}", path, e))?;
        self.load_from_json(&content)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_gemini_4_argon_registration_and_aliases() {
        let reg = ModelRegistry::new();
        for alias in &[
            "gemini-4-argon",
            "google/gemini-4-argon",
            "gemini-4.0-argon",
            "gemini4-argon",
            "argon",
        ] {
            let h = reg.lookup(alias);
            assert_eq!(h.model_id, "gemini-4-argon", "failed alias: {}", alias);
            assert_eq!(h.vendor, "Google DeepMind");
            assert!(h.status.contains("Retiring"));
            assert!(!h.is_frontier);
        }
        for alias in &["gemini-4-carbon", "google/gemini-4-carbon", "gemini-4"] {
            let h = reg.lookup(alias);
            assert_eq!(h.model_id, "gemini-4-carbon", "failed alias: {}", alias);
            assert_eq!(h.vendor, "Google DeepMind");
            assert!(h.is_frontier);
        }
    }

    #[test]
    fn test_short_key_collision_prevention() {
        let reg = ModelRegistry::new();
        // Previously, any unregistered model containing 'o' and '1' (like "cohere-v1-command")
        // matched "o1" via 2-char substring check in Step 3.
        let fallback = reg.lookup("cohere-v1-command");
        assert_ne!(fallback.model_id, "o1", "2-char 'o1' must not hijack unrelated model strings");
        assert_eq!(fallback.vendor, "Unknown/Generic");
    }

    #[test]
    fn test_openrouter_catalog_merge_preserves_curated_eol_and_saves_cache() {
        let reg = ModelRegistry::from_data(ModelHorizonData::embedded());
        let payload = r#"{
            "data": [
                { "id": "openai/gpt-7.0-nova", "name": "OpenAI GPT-7.0 Nova", "created": 1798761600 },
                { "id": "anthropic/claude-3-5-sonnet", "name": "Claude 3.5 Sonnet", "created": 1718841600 },
                { "id": "openai/gpt-7.0-nova:free", "name": "Free variant", "created": 1798761600 },
                { "id": "unknown-vendor/foo-1", "name": "Ignored Vendor", "created": 1798761600 }
            ]
        }"#;
        let today = NaiveDate::from_ymd_opt(2027, 1, 2).unwrap();
        let (entries, fmt) = ModelHorizonData::parse_live_catalog_payload(payload, today).unwrap();
        assert_eq!(fmt, "openrouter_models_api");
        let (added, _updated) = reg.merge_entries(entries, true);
        assert_eq!(added, 1, "Only newly discovered frontier vendor model should be added");

        let synced = reg.lookup("gpt-7.0-nova");
        assert_eq!(synced.vendor, "OpenAI");
        assert_eq!(synced.status, "Active (Live Synced)");

        // Curated EOL model must NEVER be revived by live catalog merge
        let eol = reg.lookup("claude-3-5-sonnet");
        assert!(
            eol.status.to_ascii_lowercase().contains("retired")
                || eol.status.to_ascii_lowercase().contains("eol"),
            "Curated EOL status was clobbered: {}",
            eol.status
        );

        // Atomic cache round-trip
        let tmp_cache = std::env::temp_dir().join(format!(
            "chronofact_horizon_cache_test_{}.json",
            std::process::id()
        ));
        reg.save_cache_atomic(&tmp_cache).unwrap();
        let reloaded_data = ModelHorizonData::parse(&std::fs::read_to_string(&tmp_cache).unwrap()).unwrap();
        let reloaded = ModelRegistry::from_data(reloaded_data);
        assert_eq!(reloaded.lookup("gpt-7.0-nova").vendor, "OpenAI");
        let _ = std::fs::remove_file(&tmp_cache);
    }

    #[tokio::test]
    async fn test_horizon_sync_blocks_ssrf_targets() {
        let reg = ModelRegistry::from_data(ModelHorizonData::embedded());
        for bad in &[
            "http://127.0.0.1:8080/models.json",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.5/internal.json",
        ] {
            let err = reg.sync_from_url(bad, None).await.unwrap_err();
            assert!(err.contains("SSRF"), "Expected SSRF rejection for {}: {}", bad, err);
        }
    }
}
