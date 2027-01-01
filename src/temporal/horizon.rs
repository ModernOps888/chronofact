use super::registry::{sanitize_horizon_field, ModelHorizon};
use super::scanner::TemporalScanResult;
use chrono::{Datelike, NaiveDate};
use serde::{Deserialize, Serialize, Serializer};

fn serialize_f32_2dp<S>(val: &f32, s: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    let rounded = ((*val as f64) * 100.0).round() / 100.0;
    s.serialize_f64(rounded)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HorizonAnalysis {
    pub current_date: NaiveDate,
    pub model_id: String,
    pub model_name: String,
    pub model_status: String,
    pub official_cutoff: NaiveDate,
    pub training_freeze: NaiveDate,
    pub days_post_cutoff: i64,
    pub days_post_freeze: i64,
    #[serde(serialize_with = "serialize_f32_2dp")]
    pub temporal_risk_score: f32,
    pub is_model_outdated_or_retired: bool,
    pub recommended_replacement: Option<String>,
    pub outdated_warnings: Vec<String>,
    pub requires_grounding: bool,
    pub calibration_block: String,
}

pub struct HorizonCalculator;

impl HorizonCalculator {
    pub fn evaluate(
        model: &ModelHorizon,
        scan: &TemporalScanResult,
        current_date: NaiveDate,
    ) -> HorizonAnalysis {
        let safe_model_id = sanitize_horizon_field(&model.model_id, 128);
        let safe_display_name = sanitize_horizon_field(&model.display_name, 160);
        let safe_vendor = sanitize_horizon_field(&model.vendor, 128);
        let mut safe_status = sanitize_horizon_field(&model.status, 160);
        let safe_notes = sanitize_horizon_field(&model.notes, 512);

        // Dynamic EOL rollover: if status carries `(EOL YYYY-MM-DD)` and `current_date >= eol_date`,
        // automatically promote `Retiring` to `Retired (End of Life YYYY-MM-DD)` without manual edits.
        if safe_status.contains("Retiring") {
            static EOL_DATE_RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
            let re = EOL_DATE_RE.get_or_init(|| {
                regex::Regex::new(r"(?i)EOL\s+(\d{4}-\d{2}-\d{2})").unwrap()
            });
            if let Some(cap) = re.captures(&safe_status) {
                if let Some(date_str) = cap.get(1).map(|m| m.as_str()) {
                    if let Ok(eol_date) = NaiveDate::parse_from_str(date_str, "%Y-%m-%d") {
                        if current_date >= eol_date {
                            safe_status = format!("Retired (End of Life {})", date_str);
                        }
                    }
                }
            }
        }

        let days_post_cutoff = (current_date - model.official_knowledge_cutoff).num_days();
        let days_post_freeze = (current_date - model.estimated_training_freeze).num_days();

        let is_retired = safe_status.contains("Retired")
            || safe_status.contains("Retiring")
            || safe_status.contains("Deprecated")
            || safe_status.contains("Superseded");

        let recommended_replacement = if safe_model_id.contains("3-5")
            || safe_model_id.contains("3-7")
            || safe_model_id.contains("claude-3")
            || safe_model_id.contains("sonnet-4-5")
            || safe_model_id.contains("opus-4-1")
        {
            Some("Claude Mythos 5.2 / Claude Opus 5.5 / Claude Sonnet 5.5".to_string())
        } else if safe_model_id.contains("gemini-3.6") || safe_model_id.contains("gemini-3.7") {
            Some("Gemini 3.8 Flash / Gemini 4 Hydrogen".to_string())
        } else if safe_model_id.contains("gemini-4-argon") || safe_model_id.contains("gemini-2") {
            Some("Gemini 4 Carbon (gemini-4-carbon) / Gemini 4 Neon".to_string())
        } else if safe_model_id.contains("llama-3-3") || safe_model_id.contains("llama-3.3") {
            Some("Llama 4 (llama-4)".to_string())
        } else if safe_model_id.contains("grok-3") || safe_model_id.contains("grok-2") {
            Some("Grok 4.7 (xAI)".to_string())
        } else if safe_model_id.contains("gpt-4")
            || safe_model_id.contains("gpt-5")
            || safe_model_id == "o3"
            || safe_model_id == "o3-mini"
            || safe_model_id == "o4-mini"
            || safe_model_id == "o1"
        {
            Some("GPT-6.3 Astra / GPT-6.2 Sol / GPT-6.1 Terra".to_string())
        } else if !scan.outdated_models_flagged.is_empty() {
            let joined = scan.outdated_models_flagged.join(" ").to_lowercase();
            if joined.contains("gemini-4-carbon") || joined.contains("gemini") {
                Some("Gemini 4 Carbon (gemini-4-carbon) / Gemini 4 Neon".to_string())
            } else if joined.contains("claude") || joined.contains("sonnet") || joined.contains("opus") || joined.contains("mythos") {
                Some("Claude Mythos 5.2 / Claude Opus 5.5 / Claude Sonnet 5.5".to_string())
            } else if joined.contains("grok") {
                Some("Grok 4.7 (xAI)".to_string())
            } else if joined.contains("gpt-4")
                || joined.contains("gpt 4")
                || joined.contains("gpt4")
                || joined.contains("gpt-5")
                || joined.contains("o3")
                || joined.contains("o4-mini")
                || joined.contains("o1")
            {
                Some("GPT-6.3 Astra / GPT-6.2 Sol / GPT-6.1 Terra".to_string())
            } else {
                None
            }
        } else {
            None
        };

        let mut outdated_warnings: Vec<String> = scan
            .outdated_models_flagged
            .iter()
            .map(|w| sanitize_horizon_field(w, 320))
            .filter(|w| !w.is_empty())
            .collect();
        if is_retired {
            outdated_warnings.push(format!(
                "Selected model '{}' is {}! {}",
                safe_display_name, safe_status, safe_notes
            ));
        }

        // If the query touches recent years or entities, and the model is post-freeze:
        let model_freeze_year = model.estimated_training_freeze.year();
        let is_post_freeze_query = scan.mentioned_years.iter().any(|&yr| yr >= model_freeze_year);

        // Calibrated Weibull epistemic hazard boost: apply only when the query carries an explicit
        // temporal, version, post-freeze, outdated-model, or frontier-AI signal so plain local coding
        // prompts do not cross the 0.35 mandatory-grounding threshold from passive freeze age alone.
        let has_version_or_ai_entity = scan.detected_entities.iter().any(|e| {
            e.chars().any(|c| c.is_ascii_digit())
                || e.contains("claude")
                || e.contains("gpt")
                || e.contains("gemini")
                || e.contains("grok")
                || e.contains("openai")
                || e.contains("anthropic")
                || e.contains("deepmind")
                || e.contains("astra")
                || e.contains("sol")
                || e.contains("mythos")
                || e.contains("fable")
                || e.contains("opus")
                || e.contains("sonnet")
                || e.contains("haiku")
                || e.contains("deepseek")
                || e.contains("llama")
                || e.contains("sota")
                || e.contains("swe-bench")
        });
        let has_explicit_temporal_signal = scan.is_temporally_sensitive
            || !scan.temporal_keywords.is_empty()
            || is_post_freeze_query
            || !scan.outdated_models_flagged.is_empty()
            || has_version_or_ai_entity;

        let effective_temporal_risk = if has_explicit_temporal_signal && days_post_freeze > 60 {
            let delta_days = (days_post_freeze - 60) as f32;
            let weibull_hazard = 1.0 - (-(delta_days / 365.0).powf(1.35)).exp();
            let boosted = (scan.temporal_risk_score + 0.25 * weibull_hazard).min(1.0);
            (boosted * 100.0).round() / 100.0
        } else {
            scan.temporal_risk_score
        };

        let requires_grounding = scan.requires_search
            || (scan.is_temporally_sensitive && days_post_freeze > 60)
            || effective_temporal_risk >= 0.35
            || is_post_freeze_query
            || is_retired;

        let warning_section = if !outdated_warnings.is_empty() {
            format!(
                "\n<CRITICAL_OUTDATED_MODEL_ALERT>\n\
                WARNING: OUTDATED/RETIRED MODEL BELIEFS DETECTED!\n\
                {}\n\
                Active Recommended Successors: {}\n\
                DO NOT generate advice relying on retired models or frozen knowledge boundaries.\n\
                </CRITICAL_OUTDATED_MODEL_ALERT>\n",
                outdated_warnings.join("\n"),
                recommended_replacement.as_deref().unwrap_or("Current active frontier models (GPT-6.3 Astra, GPT-6.2 Sol, Claude Mythos 5.2, Opus 5.5, Gemini 4 Carbon, Grok 4.7)")
            )
        } else {
            String::new()
        };

        let calibration_block = if !requires_grounding && outdated_warnings.is_empty() {
            // Nothing in the query needs fresh facts: keep the date/freeze fact, drop the long lecture.
            format!(
                "<chronofact_temporal_anchor>\n\
                [SYSTEM TEMPORAL CALIBRATION ANCHOR]\n\
                CURRENT_EVALUATION_DATE: {} | MODEL: {} | TRAINING_FREEZE: {} (+{} days) | QUERY_TEMPORAL_RISK: {:.2} | GROUNDING_MANDATORY: NO\n\
                </chronofact_temporal_anchor>",
                current_date.format("%Y-%m-%d"),
                safe_display_name,
                model.estimated_training_freeze.format("%Y-%m-%d"),
                days_post_freeze,
                effective_temporal_risk,
            )
        } else {
            format!(
            "<chronofact_temporal_anchor>\n\
            [SYSTEM TEMPORAL CALIBRATION ANCHOR]\n\
            CURRENT_EVALUATION_DATE: {}\n\
            SELECTED_MODEL: {} ({})\n\
            MODEL_STATUS: {}\n\
            OFFICIAL_KNOWLEDGE_CUTOFF: {} (Delta: +{} days)\n\
            ESTIMATED_TRAINING_FREEZE: {} (Delta: +{} days)\n\
            QUERY_TEMPORAL_RISK: {:.2}\n\
            GROUNDING_MANDATORY: {}{}\n\
            INSTRUCTION: Your internal neural weights are static and permanently frozen at the training freeze date.\n\
            Any events, tool updates, model releases, library APIs, or breaking changes after that date\n\
            do NOT exist in your weights. You MUST rely on supplied grounded research and explicitly state\n\
            knowledge boundaries rather than hallucinating plausible details.\n\
            </chronofact_temporal_anchor>",
            current_date.format("%Y-%m-%d"),
            safe_display_name,
            safe_vendor,
            safe_status,
            model.official_knowledge_cutoff.format("%Y-%m-%d"),
            days_post_cutoff,
            model.estimated_training_freeze.format("%Y-%m-%d"),
            days_post_freeze,
            effective_temporal_risk,
            if requires_grounding { "YES" } else { "NO" },
            warning_section
            )
        };

        HorizonAnalysis {
            current_date,
            model_id: safe_model_id,
            model_name: safe_display_name,
            model_status: safe_status,
            official_cutoff: model.official_knowledge_cutoff,
            training_freeze: model.estimated_training_freeze,
            days_post_cutoff,
            days_post_freeze,
            temporal_risk_score: effective_temporal_risk,
            is_model_outdated_or_retired: is_retired,
            recommended_replacement,
            outdated_warnings,
            requires_grounding,
            calibration_block,
        }
    }
}
