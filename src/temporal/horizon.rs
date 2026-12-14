use super::registry::ModelHorizon;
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
        let days_post_cutoff = (current_date - model.official_knowledge_cutoff).num_days();
        let days_post_freeze = (current_date - model.estimated_training_freeze).num_days();

        let is_retired = model.status.contains("Retired")
            || model.status.contains("Retiring")
            || model.status.contains("Deprecated")
            || model.status.contains("Superseded");

        let recommended_replacement = if model.model_id.contains("3-5")
            || model.model_id.contains("3-7")
            || model.model_id.contains("claude-3")
            || model.model_id.contains("opus-4-1")
        {
            Some("Claude Mythos 5.2 / Claude Opus 5.5 / Claude Sonnet 5.5".to_string())
        } else if model.model_id.contains("gemini-4-argon") || model.model_id.contains("gemini-2") {
            Some("Gemini 4 Carbon (gemini-4-carbon) / Gemini 4 Neon".to_string())
        } else if model.model_id.contains("grok-3") || model.model_id.contains("grok-2") {
            Some("Grok 4.7 (xAI)".to_string())
        } else if model.model_id.contains("gpt-4")
            || model.model_id.contains("gpt-5")
            || model.model_id == "o3"
            || model.model_id == "o3-mini"
            || model.model_id == "o4-mini"
            || model.model_id == "o1"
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

        let mut outdated_warnings = scan.outdated_models_flagged.clone();
        if is_retired {
            outdated_warnings.push(format!(
                "Selected model '{}' is {}! {}",
                model.display_name, model.status, model.notes
            ));
        }

        // If the query touches recent years or entities, and the model is post-freeze:
        let model_freeze_year = model.estimated_training_freeze.year();
        let is_post_freeze_query = scan.mentioned_years.iter().any(|&yr| yr >= model_freeze_year);

        // Calibrated Weibull epistemic hazard boost: models further past their training freeze
        // accumulate higher temporal drift risk when evaluating technical/temporal queries.
        let has_temporal_or_tech_signal = !scan.detected_entities.is_empty()
            || !scan.temporal_keywords.is_empty()
            || is_post_freeze_query
            || !scan.outdated_models_flagged.is_empty();

        let effective_temporal_risk = if has_temporal_or_tech_signal && days_post_freeze > 60 {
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
                recommended_replacement.as_deref().unwrap_or("Frontier Dec 2026 models (GPT-6.3 Astra, GPT-6.2 Sol, Claude Mythos 5.2, Opus 5.5, Gemini 4 Carbon, Grok 4.7)")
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
                model.display_name,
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
            model.display_name,
            model.vendor,
            model.status,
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
            model_id: model.model_id.clone(),
            model_name: model.display_name.clone(),
            model_status: model.status.clone(),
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
