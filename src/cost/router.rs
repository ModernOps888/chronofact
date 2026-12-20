use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolCandidate {
    pub name: String,
    pub description: String,
    pub server_name: String,
    pub parameters: Vec<String>,
    pub estimated_tokens: usize,
    #[serde(default)]
    pub is_pinned: bool,
}

impl ToolCandidate {
    pub fn new(name: &str, description: &str, server_name: &str, parameters: Vec<String>) -> Self {
        let total_chars = name.len() + description.len() + server_name.len() + parameters.iter().map(|p| p.len()).sum::<usize>();
        let estimated_tokens = (total_chars / 4).max(180);
        Self {
            name: name.to_string(),
            description: description.to_string(),
            server_name: server_name.to_string(),
            parameters,
            estimated_tokens,
            is_pinned: false,
        }
    }

    pub fn new_pinned(name: &str, description: &str, server_name: &str, parameters: Vec<String>) -> Self {
        let mut t = Self::new(name, description, server_name, parameters);
        t.is_pinned = true;
        t
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScoredTool {
    pub tool: ToolCandidate,
    pub relevance_score: f32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoutingResult {
    pub query: String,
    pub selected_tools: Vec<ScoredTool>,
    pub total_tools: usize,
    pub pruned_tools: usize,
    pub tokens_before: usize,
    pub tokens_after: usize,
    pub tokens_saved: usize,
    pub savings_percentage: f32,
    #[serde(default)]
    pub cost_reduction_pct: f32,
    #[serde(default)]
    pub prompt_cache_anchor: String,
}

pub struct TfidfToolRouter {
    default_threshold: f32,
    intent_dictionary: HashMap<String, Vec<String>>,
    pub always_retained: HashSet<String>,
}

impl Default for TfidfToolRouter {
    fn default() -> Self {
        Self::new(0.08)
    }
}

impl TfidfToolRouter {
    pub fn new(default_threshold: f32) -> Self {
        let mut intent_dictionary: HashMap<String, Vec<String>> = HashMap::new();
        let mappings = vec![
            ("compile", vec!["run_command", "terminal_exec", "read_file", "view_file"]),
            ("compilation", vec!["run_command", "terminal_exec", "read_file", "view_file"]),
            ("build", vec!["run_command", "terminal_exec", "read_file", "view_file"]),
            ("cargo", vec!["run_command", "terminal_exec"]),
            ("npm", vec!["run_command", "terminal_exec"]),
            ("make", vec!["run_command", "terminal_exec"]),
            ("error", vec!["read_file", "view_file", "run_command", "mobile_diagnose"]),
            ("failing", vec!["read_file", "view_file", "run_command"]),
            ("crash", vec!["read_file", "view_file", "run_command", "mobile_diagnose"]),
            ("trace", vec!["read_file", "view_file", "run_command", "mobile_inspect_trace"]),
            ("bug", vec!["read_file", "view_file", "run_command"]),
            ("test", vec!["run_command", "read_file"]),
            ("git", vec!["run_command", "git_commit"]),
            ("commit", vec!["run_command", "git_commit"]),
            ("push", vec!["run_command"]),
            ("diff", vec!["run_command", "read_file", "view_file"]),
            ("architecture", vec!["chronofact_verify_code_invariants", "spine_reality_audit", "spine_adversarial_redteam", "chronofact_memory_save"]),
            ("invariant", vec!["chronofact_verify_code_invariants", "spine_reality_audit", "chronofact_attestation_generate"]),
            ("security", vec!["chronofact_verify_code_invariants", "spine_reality_audit", "spine_adversarial_redteam"]),
            ("audit", vec!["chronofact_verify_code_invariants", "spine_reality_audit", "spine_adversarial_redteam"]),
            ("redteam", vec!["spine_adversarial_redteam", "spine_reality_audit"]),
            ("pushback", vec!["spine_verify_pushback", "chronofact_verify_claims"]),
            ("sycophancy", vec!["spine_reality_audit", "spine_verify_pushback"]),
            ("attestation", vec!["chronofact_attestation_generate", "spine_generate_gate_attestation"]),
            ("temporal", vec!["chronofact_temporal_check"]),
            ("cutoff", vec!["chronofact_temporal_check"]),
            ("freeze", vec!["chronofact_temporal_check"]),
            ("drift", vec!["chronofact_temporal_check"]),
            ("search", vec!["search_web", "web_search", "chronofact_ground_query", "read_url_content"]),
            ("docs", vec!["search_web", "read_url_content", "chronofact_ground_query"]),
            ("documentation", vec!["search_web", "read_url_content", "chronofact_ground_query"]),
            ("ground", vec!["chronofact_ground_query"]),
            ("verify", vec!["chronofact_verify_claims", "chronofact_verify_code_invariants", "spine_verify_pushback"]),
            ("fact", vec!["chronofact_verify_claims", "chronofact_ground_query", "chronofact_temporal_check"]),
        ];

        for (intent, target_tools) in mappings {
            intent_dictionary.insert(
                intent.to_string(),
                target_tools.into_iter().map(|s| s.to_string()).collect(),
            );
        }

        Self {
            default_threshold,
            intent_dictionary,
            always_retained: HashSet::new(),
        }
    }

    /// Pre-configures mandatory always-retained foundational operational tools and recovery meta-tools.
    pub fn with_foundational_pins(mut self) -> Self {
        for tool in &[
            "read_file",
            "write_file",
            "write_to_file",
            "view_file",
            "replace_file_content",
            "terminal_exec",
            "run_command",
            "chronofact_expand_tool_palette",
            "gateway_find_tools",
        ] {
            self.always_retained.insert(tool.to_string());
        }
        self
    }

    /// Adds a list of tools that must never be pruned.
    pub fn with_always_retained(mut self, retained: &[&str]) -> Self {
        for p in retained {
            self.always_retained.insert(p.to_string());
        }
        self
    }

    /// Backwards-compatible alias for with_always_retained.
    pub fn with_pinned_tools(self, pinned: &[&str]) -> Self {
        self.with_always_retained(pinned)
    }

    /// Pins an individual tool name to always be retained.
    pub fn add_always_retained(&mut self, tool_name: &str) {
        self.always_retained.insert(tool_name.to_string());
    }

    /// Backwards-compatible alias for add_always_retained.
    pub fn pin_tool(&mut self, tool_name: &str) {
        self.add_always_retained(tool_name);
    }

    pub fn route(
        &self,
        query: &str,
        tools: &[ToolCandidate],
        top_k: usize,
        min_threshold: Option<f32>,
    ) -> RoutingResult {
        let threshold = min_threshold.unwrap_or(self.default_threshold);
        let total_tokens: usize = tools.iter().map(|t| t.estimated_tokens).sum();

        if tools.is_empty() || query.trim().is_empty() {
            return RoutingResult {
                query: query.to_string(),
                selected_tools: tools.iter().map(|t| ScoredTool { tool: t.clone(), relevance_score: 1.0 }).collect(),
                total_tools: tools.len(),
                pruned_tools: 0,
                tokens_before: total_tokens,
                tokens_after: total_tokens,
                tokens_saved: 0,
                savings_percentage: 0.0,
                cost_reduction_pct: 0.0,
                prompt_cache_anchor: "[ CHRONOFACT_STATIC_TOOL_PALETTE_V1 ]".to_string(),
            };
        }

        let query_tokens = tokenize(query);

        // Detect if query is purely conceptual/abstract (e.g. "Explain how...", "What is the difference...")
        // If conceptual, suppress operational intent boost to prevent over-retaining execution tools like terminal_exec
        let is_conceptual = is_conceptual_or_abstract_query(query);

        // Detect semantic intent triggers to resolve idiomatic queries with zero unigram overlap
        let mut intent_matched_tools: HashSet<String> = HashSet::new();
        if !is_conceptual {
            for qt in &query_tokens {
                if let Some(target_list) = self.intent_dictionary.get(qt) {
                    for target in target_list {
                        intent_matched_tools.insert(target.clone());
                    }
                }
            }
        }

        // Build document tokens per tool
        let mut doc_tokens: Vec<Vec<String>> = Vec::new();
        for tool in tools {
            let mut text = format!("{} {} {}", tool.name, tool.server_name, tool.description);
            for param in &tool.parameters {
                text.push(' ');
                text.push_str(param);
            }
            doc_tokens.push(tokenize(&text));
        }

        // Calculate IDF across the toolset
        let total_docs = doc_tokens.len() as f32;
        let mut doc_freq: HashMap<String, usize> = HashMap::new();
        for tokens in &doc_tokens {
            let unique: HashSet<&String> = tokens.iter().collect();
            for token in unique {
                *doc_freq.entry(token.clone()).or_insert(0) += 1;
            }
        }

        let idf: HashMap<String, f32> = doc_freq
            .iter()
            .map(|(token, df)| {
                let idf_val = (total_docs / (*df as f32 + 1.0)).ln() + 1.0;
                (token.clone(), idf_val)
            })
            .collect();

        let avg_doc_len = if doc_tokens.is_empty() {
            1.0
        } else {
            (doc_tokens.iter().map(|d| d.len()).sum::<usize>() as f32 / total_docs).max(1.0)
        };
        let query_lower = query.to_lowercase();

        // Precompute query TF and norm once outside the per-tool loop
        let q_tf = term_freq_borrowed(&query_tokens);
        let mut q_norm_sq = 0.0_f32;
        let q_weighted: Vec<(&str, f32)> = q_tf
            .iter()
            .map(|(&term, &q_val)| {
                let idf_val = idf.get(term).copied().unwrap_or(1.0);
                let w = q_val * idf_val;
                q_norm_sq += w * w;
                (term, w)
            })
            .collect();
        let q_norm = q_norm_sq.sqrt();

        // Score tools with hybrid TF-IDF + BM25 length normalization + Server Boost + Semantic Intent Boost
        let mut scored: Vec<(usize, f32)> = doc_tokens
            .iter()
            .enumerate()
            .map(|(i, tokens)| {
                let raw_sim = if q_norm == 0.0 || tokens.is_empty() {
                    0.0
                } else {
                    let d_tf = term_freq_borrowed(tokens);
                    let mut dot_product = 0.0_f32;
                    let mut d_norm_sq = 0.0_f32;
                    for (&term, &d_val) in &d_tf {
                        let idf_val = idf.get(term).copied().unwrap_or(1.0);
                        let d_weight = d_val * idf_val;
                        d_norm_sq += d_weight * d_weight;
                        if let Some(&(_, q_weight)) = q_weighted.iter().find(|&&(qt, _)| qt == term) {
                            dot_product += q_weight * d_weight;
                        }
                    }
                    let d_norm = d_norm_sq.sqrt();
                    if d_norm == 0.0 { 0.0 } else { dot_product / (q_norm * d_norm) }
                };
                // BM25-style length normalization (BM25_B = 0.3, adopted from MCPlex)
                let doc_len = tokens.len().max(1) as f32;
                let len_norm = 1.0 - 0.3 + 0.3 * (doc_len / avg_doc_len);
                let mut score = raw_sim / len_norm.sqrt();

                let tool = &tools[i];
                // Server-name boost (1.3x, adopted from MCPlex) when query mentions server name
                let srv_lower = tool.server_name.to_lowercase();
                if srv_lower.len() >= 3 && query_lower.contains(&srv_lower) {
                    score = (score * 1.3).min(1.0);
                }

                // If semantic intent matched, boost relevance score
                if intent_matched_tools.contains(&tool.name) {
                    score = (score + 0.35).min(1.0);
                }
                (i, score)
            })
            .filter(|(i, score)| {
                let tool = &tools[*i];
                let is_pinned = !is_conceptual
                    && (tool.is_pinned || self.always_retained.contains(&tool.name));
                is_pinned || *score >= threshold
            })
            .collect();

        // Sort descending by score
        scored.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));

        // Always-Retain Pinning enforcement: Pinned tools must never be pruned on operational tasks
        let mut selected_indices: Vec<(usize, f32)> = Vec::new();
        let mut added_indices: HashSet<usize> = HashSet::new();

        // 1. Add all pinned tools first (suppressed on conceptual queries)
        if !is_conceptual {
            for (i, tool) in tools.iter().enumerate() {
                if tool.is_pinned || self.always_retained.contains(&tool.name) {
                    let score = scored.iter().find(|(idx, _)| *idx == i).map(|(_, s)| *s).unwrap_or(1.0);
                    selected_indices.push((i, score));
                    added_indices.insert(i);
                }
            }
        }


        // 2. Fill remaining slots up to (pinned_count + top_k) with highest scoring query-matched tools
        let pinned_count = selected_indices.len();
        let target_total = pinned_count + top_k;
        for (i, score) in scored {
            if !added_indices.contains(&i) {
                if selected_indices.len() >= target_total {
                    break;
                }
                selected_indices.push((i, score));
                added_indices.insert(i);
            }
        }

        // 3. Fallback Semantic Gating: If unigram extraction yields an empty intersection across all tools
        // and no pinned tools are present, fall back to retaining top_k tools rather than leaving the agent blind
        if selected_indices.is_empty() {
            if is_conceptual {
                for (i, tool) in tools.iter().enumerate() {
                    if !self.always_retained.contains(&tool.name) && !ALWAYS_RETAINED.contains(&tool.name.as_str()) {
                        selected_indices.push((i, 0.5));
                        if selected_indices.len() >= top_k {
                            break;
                        }
                    }
                }
            }
            if selected_indices.is_empty() {
                for (i, _) in tools.iter().enumerate().take(top_k.min(tools.len())) {
                    selected_indices.push((i, 0.5));
                }
            }
        }

        let selected_tools: Vec<ScoredTool> = selected_indices
            .into_iter()
            .map(|(i, score)| ScoredTool {
                tool: tools[i].clone(),
                relevance_score: (score * 100.0).round() / 100.0,
            })
            .collect();

        let tokens_after: usize = selected_tools.iter().map(|s| s.tool.estimated_tokens).sum();
        let tokens_saved = total_tokens.saturating_sub(tokens_after);
        let savings_percentage = if total_tokens > 0 {
            (tokens_saved as f32 / total_tokens as f32) * 100.0
        } else {
            0.0
        };

        let pruned_count = tools.len().saturating_sub(selected_tools.len());
        let rounded_savings = (savings_percentage * 10.0).round() / 10.0;

        RoutingResult {
            query: query.to_string(),
            selected_tools,
            total_tools: tools.len(),
            pruned_tools: pruned_count,
            tokens_before: total_tokens,
            tokens_after,
            tokens_saved,
            savings_percentage: rounded_savings,
            cost_reduction_pct: rounded_savings,
            prompt_cache_anchor: "[ CHRONOFACT_STATIC_TOOL_PALETTE_V1 ]".to_string(),
        }
    }

    /// Routes tools while enforcing a minimum token floor to satisfy provider prompt caching thresholds.
    /// Retains top-scoring tools until the total estimated tokens is >= `token_floor` or all candidate tools are included.
    pub fn route_with_token_floor(
        &self,
        query: &str,
        tools: &[ToolCandidate],
        top_k: usize,
        token_floor: usize,
        threshold: Option<f32>,
    ) -> RoutingResult {
        let base_result = self.route(query, tools, top_k, threshold);
        if base_result.tokens_after >= token_floor || base_result.selected_tools.len() >= tools.len() {
            return base_result;
        }

        let is_conceptual = is_conceptual_or_abstract_query(query);
        let q_unigrams = extract_unigrams(query);
        let mut selected_names: HashSet<String> = base_result
            .selected_tools
            .iter()
            .map(|s| s.tool.name.clone())
            .collect();

        let mut candidate_pool: Vec<(usize, f32)> = Vec::new();
        for (i, tool) in tools.iter().enumerate() {
            if !selected_names.contains(&tool.name) {
                if is_conceptual && (tool.is_pinned || self.always_retained.contains(&tool.name) || ALWAYS_RETAINED.contains(&tool.name.as_str())) {
                    continue;
                }
                let sim = compute_tool_similarity(&q_unigrams, tool);
                candidate_pool.push((i, sim));
            }
        }

        candidate_pool.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));

        let mut selected_tools = base_result.selected_tools;
        let mut current_tokens = base_result.tokens_after;

        for (idx, score) in candidate_pool {
            if current_tokens >= token_floor {
                break;
            }
            let candidate_tool = tools[idx].clone();
            current_tokens += candidate_tool.estimated_tokens;
            selected_names.insert(candidate_tool.name.clone());
            selected_tools.push(ScoredTool {
                tool: candidate_tool,
                relevance_score: (score * 100.0).round() / 100.0,
            });
        }

        let total_tokens = base_result.tokens_before;
        let tokens_after = current_tokens;
        let tokens_saved = total_tokens.saturating_sub(tokens_after);
        let savings_percentage = if total_tokens > 0 {
            (tokens_saved as f32 / total_tokens as f32) * 100.0
        } else {
            0.0
        };
        let pruned_count = tools.len().saturating_sub(selected_tools.len());
        let rounded_savings = (savings_percentage * 10.0).round() / 10.0;

        RoutingResult {
            query: query.to_string(),
            selected_tools,
            total_tools: tools.len(),
            pruned_tools: pruned_count,
            tokens_before: total_tokens,
            tokens_after,
            tokens_saved,
            savings_percentage: rounded_savings,
            cost_reduction_pct: rounded_savings,
            prompt_cache_anchor: "[ CHRONOFACT_STATIC_TOOL_PALETTE_V1 ]".to_string(),
        }
    }
}

/// Splits camelCase and PascalCase identifiers into constituent words while retaining the compound
/// identifier only for tokens that actually split, preventing 2x TF duplication of normal words.
fn expand_identifiers(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 32);
    for raw_word in text.split(|c: char| !c.is_alphanumeric()) {
        if raw_word.is_empty() {
            continue;
        }
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(raw_word);

        let chars: Vec<char> = raw_word.chars().collect();
        let mut split_word = String::new();
        let mut did_split = false;
        for i in 0..chars.len() {
            let c = chars[i];
            if i > 0 && c.is_uppercase() {
                let prev = chars[i - 1];
                let next_is_lower = chars.get(i + 1).map(|n| n.is_lowercase()).unwrap_or(false);
                if prev.is_lowercase() || prev.is_ascii_digit() || (prev.is_uppercase() && next_is_lower) {
                    split_word.push(' ');
                    did_split = true;
                }
            }
            split_word.push(c);
        }
        if did_split {
            out.push(' ');
            out.push_str(&split_word);
        }
    }
    out
}

fn tokenize(text: &str) -> Vec<String> {
    const STOPWORDS: &[&str] = &[
        "a", "an", "the", "is", "are", "was", "were", "be", "been", "being", "have", "has", "had",
        "do", "does", "did", "will", "would", "could", "should", "can", "to", "of", "in", "for",
        "on", "with", "at", "by", "from", "as", "into", "through", "during", "before", "after",
        "above", "below", "between", "out", "off", "over", "under", "again", "further", "then",
        "once", "here", "there", "when", "where", "why", "how", "all", "both", "each", "few",
        "more", "most", "other", "some", "such", "no", "not", "only", "own", "same", "so",
        "than", "too", "very", "just", "or", "and", "but", "if", "this", "that", "these",
        "those", "it", "its", "please", "me", "my", "we", "our", "you", "your",
    ];

    let expanded = expand_identifiers(text);
    let base_tokens: Vec<String> = expanded
        .to_lowercase()
        .split(|c: char| !c.is_alphanumeric())
        .filter(|s| s.len() > 1 && !STOPWORDS.contains(s))
        .map(|s| s.to_string())
        .collect();

    let mut result = Vec::with_capacity(base_tokens.len() * 2);
    let mut seen_stems = HashSet::new();
    for tok in base_tokens {
        // Add a 5-char subword stem for morphological variants (e.g., postgres/postgresql, query/queries, migrate/migration)
        if tok.chars().count() >= 5 {
            let stem_chars: String = tok.chars().take(5).collect();
            let stem = format!("#{}", stem_chars);
            if seen_stems.insert(stem.clone()) {
                result.push(stem);
            }
        }
        result.push(tok);
    }
    result
}

fn term_freq_borrowed<'a>(tokens: &'a [String]) -> HashMap<&'a str, f32> {
    let mut tf: HashMap<&'a str, f32> = HashMap::with_capacity(tokens.len());
    let mut total_weight = 0.0_f32;
    for token in tokens {
        let w = if token.starts_with('#') { 0.5 } else { 1.0 };
        *tf.entry(token.as_str()).or_insert(0.0) += w;
        total_weight += w;
    }
    if total_weight > 0.0 {
        for val in tf.values_mut() {
            *val /= total_weight;
        }
    }
    tf
}

/// Alias for ToolCandidate conforming to enterprise tool schema specifications.
pub type ToolSchema = ToolCandidate;

/// Mandatory foundational execution primitives and dynamic recovery meta-tools that must never be pruned.
pub const ALWAYS_RETAINED: &[&str] = &[
    "read_file",
    "write_file",
    "write_to_file",
    "view_file",
    "replace_file_content",
    "terminal_exec",
    "run_command",
    "bash",
    "chronofact_expand_tool_palette",
    "gateway_find_tools",
];

/// Extracts normalized unigram tokens from text.
pub fn extract_unigrams(text: &str) -> Vec<String> {
    tokenize(text)
}

/// Computes lexical token overlap similarity between query tokens and a tool candidate schema.
pub fn compute_tool_similarity(query_tokens: &[String], tool: &ToolCandidate) -> f32 {
    let mut tool_text = format!("{} {} {}", tool.name, tool.server_name, tool.description);
    for param in &tool.parameters {
        tool_text.push(' ');
        tool_text.push_str(param);
    }
    let doc_tokens = tokenize(&tool_text);
    if query_tokens.is_empty() || doc_tokens.is_empty() {
        return 0.0;
    }
    let query_set: HashSet<&String> = query_tokens.iter().collect();
    let doc_set: HashSet<&String> = doc_tokens.iter().collect();
    let intersection = query_set.intersection(&doc_set).count() as f32;
    let union = query_set.union(&doc_set).count() as f32;
    if union == 0.0 { 0.0 } else { intersection / union }
}

/// Direct functional tool routing with mandatory ALWAYS_RETAINED whitelist
/// and top-k fallback when lexical overlap yields zero matches.
pub fn route_tools(query: &str, tools: &[ToolSchema], threshold: f32) -> Vec<ToolSchema> {
    let is_conceptual = is_conceptual_or_abstract_query(query);
    let q_unigrams = extract_unigrams(query);
    
    let mut selected: Vec<ToolSchema> = tools.iter()
        .filter(|t| {
            (!is_conceptual && ALWAYS_RETAINED.contains(&t.name.as_str()))
                || compute_tool_similarity(&q_unigrams, t) >= threshold
        })
        .cloned()
        .collect();

    // Fallback Semantic Gating: When unigram extraction yields an empty intersection across all tools
    // and no pinned tools are present, fall back to retaining top-k tools rather than leaving the agent blind.
    if selected.is_empty() && !tools.is_empty() {
        if is_conceptual {
            let non_exec: Vec<ToolSchema> = tools.iter()
                .filter(|t| !ALWAYS_RETAINED.contains(&t.name.as_str()))
                .take(3)
                .cloned()
                .collect();
            if !non_exec.is_empty() {
                selected = non_exec;
            } else {
                selected = tools.iter().take(3.min(tools.len())).cloned().collect();
            }
        } else {
            selected = tools.iter().take(3.min(tools.len())).cloned().collect();
        }
    }

    selected
}

/// Direct functional tool routing with token floor enforcement to guarantee prompt cache activation.
pub fn route_tools_with_token_floor(
    query: &str,
    tools: &[ToolSchema],
    threshold: f32,
    token_floor: usize,
) -> Vec<ToolSchema> {
    let mut selected = route_tools(query, tools, threshold);
    let mut current_tokens: usize = selected.iter().map(|t| t.estimated_tokens).sum();
    if current_tokens >= token_floor || selected.len() >= tools.len() {
        return selected;
    }

    let is_conceptual = is_conceptual_or_abstract_query(query);
    let q_unigrams = extract_unigrams(query);
    let mut selected_names: HashSet<String> = selected.iter().map(|t| t.name.clone()).collect();

    let mut remaining: Vec<(usize, f32)> = tools
        .iter()
        .enumerate()
        .filter(|(_, t)| {
            if selected_names.contains(&t.name) {
                return false;
            }
            if is_conceptual && ALWAYS_RETAINED.contains(&t.name.as_str()) {
                return false;
            }
            true
        })
        .map(|(idx, t)| (idx, compute_tool_similarity(&q_unigrams, t)))
        .collect();

    remaining.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));

    for (idx, _) in remaining {
        if current_tokens >= token_floor {
            break;
        }
        let t = tools[idx].clone();
        current_tokens += t.estimated_tokens;
        selected_names.insert(t.name.clone());
        selected.push(t);
    }

    selected
}

/// Discriminates between purely conceptual/educational inquiries (where operational execution tools
/// should be pruned to maximize token economy) and actionable diagnostic/engineering tasks
/// (where operational execution primitives like `terminal_exec` and `read_file` are strictly required).
pub fn is_conceptual_or_abstract_query(query: &str) -> bool {
    let q = query.trim().to_lowercase();
    if q.is_empty() {
        return false;
    }

    // Concrete execution/failure indicators that MUST NEVER be classified as conceptual
    const DIAGNOSTIC_TRIGGERS: &[&str] = &[
        "error code",
        "exit code",
        "exit status",
        "failing",
        "failed",
        "failure",
        "error[e",
        "panicked",
        "panic:",
        "segfault",
        "traceback",
        "exception in thread",
        "nullpointer",
        "build error",
        "syntax error",
        "cannot compile",
        "won't compile",
        "doesn't compile",
        "fix this",
        "debug this",
        "reproduce",
        "patch this",
        "broken build",
    ];

    for trigger in DIAGNOSTIC_TRIGGERS {
        if q.contains(trigger) {
            return false;
        }
    }

    // Conceptual / educational query patterns
    const CONCEPTUAL_PREFIXES: &[&str] = &[
        "explain",
        "what is",
        "what are",
        "what does",
        "how does",
        "how do",
        "why does",
        "tell me about",
        "describe",
        "overview of",
        "concept of",
        "theory behind",
        "compare",
        "difference between",
        "tutorial on",
        "deep dive into",
    ];

    for prefix in CONCEPTUAL_PREFIXES {
        if q.starts_with(prefix) {
            return true;
        }
    }

    // Additional generalized conceptual patterns
    const CONCEPTUAL_SUBSTRINGS: &[&str] = &[
        "difference between",
        "mental model",
        "theoretical",
        "conceptually",
        "best practices for",
        "principles of",
        "architecture of",
        "mechanics of",
        "high level overview",
    ];
    for sub in CONCEPTUAL_SUBSTRINGS {
        if q.contains(sub) {
            return true;
        }
    }

    false
}


