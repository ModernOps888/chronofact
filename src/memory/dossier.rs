use super::calibrator::{EmbeddingProvider, MemoryCalibrator};
use super::l2_ledger::EpisodicLedger;
use super::l3_graph::SemanticEntityGraph;
use rusqlite::{Connection, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectDossier {
    pub project_id: String,
    pub generated_at: String,
    pub active_tech_stack: Vec<String>,
    pub architectural_invariants: Vec<String>,
    pub recent_decisions: Vec<String>,
    pub dossier_markdown: String,
}

const DOSSIER_STOPWORDS: &[&str] = &[
    "the", "is", "at", "which", "on", "and", "a", "an", "in", "to", "for", "with", "as",
    "by", "that", "this", "it", "are", "be", "or", "from", "how", "what", "when", "where",
    "who", "why", "can", "you", "tell", "me", "about", "please", "we", "do", "does", "did",
    "i", "my", "our", "your", "their", "so", "now", "like", "have", "has", "had", "was",
    "were", "will", "would", "should", "could", "into", "after", "before", "under", "over",
    "between", "give", "show", "state", "name", "explain", "then", "than", "also", "just",
];

/// Generic engineering/calendar words that must NEVER trigger a domain dossier or L2 event match
/// on their own without at least one concrete domain/entity token.
const GENERIC_ROUTING_NOISE: &[&str] = &[
    "port", "ports", "version", "versions", "release", "released", "spec", "protocol",
    "code", "file", "files", "system", "service", "server", "client", "app", "application",
    "model", "models", "test", "tests", "fix", "fixed", "run", "running", "build", "use",
    "used", "using", "update", "updated", "check", "config", "data", "type", "value",
    "current", "currently", "latest", "newest", "exact", "default", "status", "rule",
    "january", "february", "march", "april", "may", "june", "july", "august", "september",
    "october", "november", "december",
];

fn is_noise_or_bare_number(tok: &str) -> bool {
    if tok.len() < 2 || DOSSIER_STOPWORDS.contains(&tok) || GENERIC_ROUTING_NOISE.contains(&tok) {
        return true;
    }
    // Exclude bare calendar years (`2020..2039`) and pure numeric literals
    if tok.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    false
}

/// Tokenizes identifiers across non-alphanumerics AND `camelCase`/`PascalCase` boundaries so
/// `AuthenticationFlow` / `authentication_flow` yields `["authentication", "flow"]` without
/// false substring matches like `"then"` inside `"authenticationflow"` or `"port"` inside `"report"`.
fn split_identifier_segments(text: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    for raw_part in text.split(|c: char| !c.is_alphanumeric()) {
        if raw_part.is_empty() {
            continue;
        }
        let lower_whole = raw_part.to_lowercase();
        if lower_whole.len() >= 2 {
            tokens.push(lower_whole);
        }
        // Also split camelCase / PascalCase sub-words
        let mut cur = String::new();
        let mut prev_lower = false;
        for ch in raw_part.chars() {
            if ch.is_uppercase() && prev_lower && cur.len() >= 2 {
                tokens.push(cur.to_lowercase());
                cur.clear();
            }
            cur.push(ch);
            prev_lower = ch.is_lowercase();
        }
        if cur.len() >= 2 {
            let sub = cur.to_lowercase();
            if !tokens.contains(&sub) {
                tokens.push(sub);
            }
        }
    }
    tokens
}

/// Extracts high-salience domain identifiers from a query (hyphenated codes like `zaphod-999`,
/// `pep-810`, `cve-2026-9739`, backticked symbols, or mid-sentence capitalized proper nouns).
fn extract_salient_query_entities(query: &str) -> HashSet<String> {
    static HYPHEN_OR_BACKTICK_RE: std::sync::OnceLock<(regex::Regex, regex::Regex)> =
        std::sync::OnceLock::new();
    let (hyphen_re, backtick_re) = HYPHEN_OR_BACKTICK_RE.get_or_init(|| {
        (
            regex::Regex::new(r"\b[A-Za-z][A-Za-z0-9]*-[A-Za-z0-9][A-Za-z0-9.-]*\b").unwrap(),
            regex::Regex::new(r"`([A-Za-z_][A-Za-z0-9_.:/-]{2,})`").unwrap(),
        )
    });

    let mut salient = HashSet::new();
    for mat in hyphen_re.find_iter(query) {
        let low = mat.as_str().to_lowercase();
        if low.len() >= 4 && !GENERIC_ROUTING_NOISE.contains(&low.as_str()) {
            salient.insert(low);
        }
    }
    for cap in backtick_re.captures_iter(query) {
        if let Some(m) = cap.get(1) {
            let low = m.as_str().to_lowercase();
            if !is_noise_or_bare_number(&low) {
                salient.insert(low);
            }
        }
    }
    let skip_caps: &[&str] = &[
        "what", "which", "when", "where", "who", "how", "why", "explain", "describe", "fictional",
        "world", "championship", "prize", "project", "january", "february", "march", "april",
        "may", "june", "july", "august", "september", "october", "november", "december",
    ];
    let raw_words: Vec<&str> = query
        .split(|c: char| !c.is_alphanumeric() && c != '_' && c != '-')
        .filter(|w| !w.is_empty())
        .collect();
    for (idx, &w) in raw_words.iter().enumerate() {
        let has_inner_upper = w.chars().skip(1).any(|c| c.is_uppercase());
        let is_mid_sentence_proper = idx > 0 && w.chars().next().is_some_and(|c| c.is_uppercase());
        if (has_inner_upper || is_mid_sentence_proper) && w.len() >= 4 {
            let low = w.to_lowercase();
            if !skip_caps.contains(&low.as_str()) && !is_noise_or_bare_number(&low) {
                salient.insert(low);
            }
        }
    }
    salient
}

fn text_matches_any_salient(text_lower: &str, seg_set: &HashSet<String>, salient: &HashSet<String>) -> bool {
    for ent in salient {
        if seg_set.contains(ent) || text_lower.contains(ent.as_str()) {
            return true;
        }
        // Also allow all sub-parts of a hyphenated salient identifier (`pep-810` -> `pep` + `810`)
        if ent.contains('-') {
            let parts: Vec<&str> = ent.split('-').filter(|p| p.len() >= 2).collect();
            if parts.len() >= 2 && parts.iter().all(|p| seg_set.contains(*p)) {
                return true;
            }
        }
    }
    false
}

pub struct DossierCompiler;

impl DossierCompiler {
    pub fn compile(conn: &Connection, project_id: &str, query: Option<&str>) -> Result<ProjectDossier> {
        Self::compile_as_of(conn, project_id, query, None)
    }

    pub fn compile_as_of(
        conn: &Connection,
        project_id: &str,
        query: Option<&str>,
        as_of: Option<&str>,
    ) -> Result<ProjectDossier> {
        let now_dt = chrono::Utc::now();
        let now = now_dt.to_rfc3339();

        // 1. Fetch L3 entities for the project (active-only by default, or point-in-time `as_of`)
        let all_entities = SemanticEntityGraph::query_entities_as_of(conn, project_id, "", as_of)?;

        let mut query_tokens: Vec<String> = Vec::new();
        if let Some(q) = query {
            for seg in split_identifier_segments(q.trim()) {
                if !is_noise_or_bare_number(&seg) && !query_tokens.contains(&seg) {
                    query_tokens.push(seg);
                }
            }
        }
        let salient_entities = query.map(extract_salient_query_entities).unwrap_or_default();

        // 2. Relevance filtering + Salience Guard + MemoryCalibrator + temporal recency decay
        let entities: Vec<super::l3_graph::ProjectEntity> = if query.is_some() {
            if query_tokens.is_empty() && salient_entities.is_empty() {
                Vec::new()
            } else {
                let mut scored_candidates: Vec<(super::l3_graph::ProjectEntity, f32)> = Vec::new();
                for e in all_entities {
                    let name_lower = e.entity_name.to_lowercase();
                    let def_lower = e.definition.to_lowercase();
                    let name_segs: HashSet<String> = split_identifier_segments(&e.entity_name).into_iter().collect();
                    let def_segs: HashSet<String> = split_identifier_segments(&e.definition).into_iter().collect();
                    let mut all_segs = name_segs.clone();
                    all_segs.extend(def_segs.iter().cloned());
                    let combined_lower = format!("{name_lower} {def_lower}");

                    // Entity-Salience Gate (Axiom Track 2C): if the query names concrete proper/versioned
                    // entities (e.g. `Zaphod-999`, `Origami`, `PEP-810`) and this candidate matches none
                    // of them, require >= 2 distinct domain token hits in the entity name itself.
                    let salient_hit = !salient_entities.is_empty()
                        && text_matches_any_salient(&combined_lower, &all_segs, &salient_entities);

                    let mut name_hits = 0usize;
                    let mut matched_weight = 0.0_f32;
                    for t in &query_tokens {
                        if name_segs.contains(t) {
                            matched_weight += 2.0;
                            name_hits += 1;
                        } else if def_segs.contains(t) {
                            matched_weight += 1.0;
                        }
                    }
                    if salient_hit {
                        matched_weight += 2.5;
                    } else if !salient_entities.is_empty() && name_hits < 2 {
                        continue;
                    }

                    if matched_weight > 0.0 {
                        let denom = (query_tokens.len().max(1)) as f32;
                        let raw_lexical = (matched_weight / denom).min(1.0);

                        // Exponential temporal recency decay: exp(-0.002 * age_days), bounded in [0.85, 1.0]
                        let age_days = chrono::DateTime::parse_from_rfc3339(&e.updated_at)
                            .map(|dt| {
                                (now_dt.signed_duration_since(dt.with_timezone(&chrono::Utc)).num_days() as f32)
                                    .max(0.0)
                            })
                            .unwrap_or(0.0);
                        let recency_weight = (-0.002_f32 * age_days).exp().clamp(0.85, 1.0);
                        let calibrated_score = raw_lexical * recency_weight;
                        scored_candidates.push((e, calibrated_score));
                    }
                }

                MemoryCalibrator::filter_adaptive(
                    scored_candidates,
                    EmbeddingProvider::LexicalTokenOverlap,
                    0.25,
                    15,
                )
                .into_iter()
                .map(|(e, _)| e)
                .collect()
            }
        } else {
            all_entities
        };

        let mut active_tech_stack = Vec::new();
        let mut architectural_invariants = Vec::new();

        for e in &entities {
            let norm_type = e.entity_type.trim().to_uppercase();
            match norm_type.as_str() {
                "TECH_STACK" | "DEPENDENCY" | "FRAMEWORK" | "RUNTIME" | "LIBRARY" => {
                    active_tech_stack.push(format!("{} (v{}) - {}", e.entity_name, e.version, e.definition));
                }
                "ARCHITECTURE_RULE" | "API_CONTRACT" | "DATABASE_SCHEMA" | "DATA_MODEL" | "INVARIANT" | "SECURITY_RULE" => {
                    architectural_invariants.push(format!("[{}] {}: {}", norm_type, e.entity_name, e.definition));
                }
                other if !other.is_empty() => {
                    architectural_invariants.push(format!("[{}] {}: {}", other, e.entity_name, e.definition));
                }
                _ => {}
            }
        }

        // 3. Fetch L2 recent events: apply the same noise-immune & salience-gated filter
        let recent_events = if query.is_some() {
            if query_tokens.is_empty() && salient_entities.is_empty() {
                Vec::new()
            } else {
                let candidate_events = EpisodicLedger::get_recent_events_for_project(conn, project_id, 25)?;
                candidate_events
                    .into_iter()
                    .filter(|ev| {
                        let desc_lower = ev.description.to_lowercase();
                        let desc_segs: HashSet<String> = split_identifier_segments(&ev.description).into_iter().collect();
                        if !salient_entities.is_empty() {
                            return text_matches_any_salient(&desc_lower, &desc_segs, &salient_entities);
                        }
                        let hits = query_tokens.iter().filter(|t| desc_segs.contains(*t)).count();
                        hits >= 1 && (query_tokens.len() == 1 || hits >= 2 || active_tech_stack.len() + architectural_invariants.len() > 0)
                    })
                    .take(5)
                    .collect()
            }
        } else {
            EpisodicLedger::get_recent_events_for_project(conn, project_id, 10)?
        };

        let mut recent_decisions = Vec::new();
        for ev in &recent_events {
            recent_decisions.push(format!("(Session {}) [{}]: {}", ev.session_id, ev.event_type, ev.description));
        }

        // Zero-Pollution & Empty-Shell Guard: If a query was explicitly provided and NO relevant
        // tech stack, invariants, or session decisions matched, return an empty dossier string!
        if query.is_some()
            && active_tech_stack.is_empty()
            && architectural_invariants.is_empty()
            && recent_decisions.is_empty()
        {
            return Ok(ProjectDossier {
                project_id: project_id.to_string(),
                generated_at: now,
                active_tech_stack,
                architectural_invariants,
                recent_decisions,
                dossier_markdown: String::new(),
            });
        }

        // 4. Assemble Markdown Dossier (Header without dynamic timestamp for 100% KV cache prefix hits)
        let escape_attr = |s: &str| -> String {
            s.replace('&', "&amp;")
                .replace('"', "&quot;")
                .replace('<', "&lt;")
                .replace('>', "&gt;")
        };
        let defang_dossier = |s: &str| -> String {
            static DOSSIER_CLOSE_RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
            let re = DOSSIER_CLOSE_RE.get_or_init(|| {
                regex::Regex::new(r"(?i)</?\s*chronofact_project_truth_dossier\b[^>]*>").unwrap()
            });
            re.replace_all(s, "[DEFANGED_DOSSIER_TAG]").into_owned()
        };

        let safe_proj = escape_attr(project_id);
        let mut md = format!(
            "<chronofact_project_truth_dossier project=\"{}\">\n\
            ### 📌 ChronoFact Persistent Project Memory (Cross-Session Truth)\n\n",
            safe_proj
        );

        if !active_tech_stack.is_empty() {
            md.push_str("#### ⚙️ Active Tech Stack & Invariants\n");
            for item in &active_tech_stack {
                md.push_str(&format!("* {}\n", defang_dossier(item)));
            }
        }

        if !architectural_invariants.is_empty() {
            md.push_str("\n#### 🏛️ Architecture Rules & Contracts\n");
            for item in &architectural_invariants {
                md.push_str(&format!("* {}\n", defang_dossier(item)));
            }
        }

        if !recent_decisions.is_empty() {
            md.push_str("\n#### 📜 Recent Session Decisions (Past Chats)\n");
            for dec in &recent_decisions {
                md.push_str(&format!("* {}\n", defang_dossier(dec)));
            }
        }

        md.push_str("\n<!-- ChronoFact Memory Snapshot: deterministic-kv-prefix -->\n</chronofact_project_truth_dossier>\n");

        Ok(ProjectDossier {
            project_id: project_id.to_string(),
            generated_at: now,
            active_tech_stack,
            architectural_invariants,
            recent_decisions,
            dossier_markdown: md,
        })
    }
}
