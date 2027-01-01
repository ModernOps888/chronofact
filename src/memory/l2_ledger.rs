use rusqlite::{params, Connection, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const MAX_TELEMETRY_QUERY_BYTES: usize = 2_048;
const MAX_TELEMETRY_DIFF_BYTES: usize = 4_096;
const MAX_TELEMETRY_TEXT_BYTES: usize = 8_192;
const MAX_TELEMETRY_JSON_BYTES: usize = 16_384;

/// Bounds persisted telemetry columns on a valid UTF-8 boundary so multi-kilobyte file audits
/// cannot bloat SQLite pages, appending a 12-hex SHA-256 digest suffix whenever truncated.
pub fn cap_telemetry_text(raw: &str, max_bytes: usize) -> String {
    if raw.len() <= max_bytes {
        return raw.to_string();
    }
    let mut hasher = Sha256::new();
    hasher.update(raw.as_bytes());
    let digest = format!("{:x}", hasher.finalize());
    let cut = raw.floor_char_boundary(max_bytes);
    format!("{}...[truncated {}B sha256={}]", &raw[..cut], raw.len(), &digest[..12])
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionEvent {
    pub id: i64,
    pub session_id: String,
    pub timestamp: String,
    pub event_type: String, // e.g. "DECISION", "CODE_CHANGE", "ARCHITECTURE"
    pub description: String,
    pub context_diff: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionSummary {
    pub session_id: String,
    pub project_id: String,
    pub created_at: String,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriftEvent {
    pub id: i64,
    pub timestamp: String,
    pub project_id: String,
    pub model_id: String,
    pub query: String,
    pub days_post_freeze: i64,
    pub temporal_risk_score: f32,
    pub outdated_topics_caught: String,
    pub intervention_type: String,
    pub ground_truth_retrieved: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EpistemicTrajectory {
    pub id: i64,
    pub timestamp: String,
    pub project_id: String,
    pub model_id: String,
    pub query: String,
    pub draft_response: String,
    pub verified_claims_json: String,
    pub contradicted_claims_json: String,
    pub unverified_claims_json: String,
    pub source_evidence_json: String,
    pub hallucination_risk_index: f32,
    pub intervention_type: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PostTrainingPair {
    pub id: i64,
    pub timestamp: String,
    pub project_id: String,
    pub prompt: String,
    pub response: String,
    pub label: String,
    pub kto_weight: f32,
    pub source_evidence: String,
    pub reward_score: f32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RetentionReport {
    pub drift_events_deleted: usize,
    pub cost_events_deleted: usize,
    pub trajectories_deleted: usize,
    pub training_pairs_deleted: usize,
    pub session_events_deleted: usize,
    pub orphan_sessions_deleted: usize,
    pub stale_entities_deleted: usize,
    pub wal_checkpointed: bool,
    pub pages_reclaimed: bool,
}

pub struct EpisodicLedger;

impl EpisodicLedger {
    pub fn init_tables(conn: &Connection) -> Result<()> {
        conn.execute(
            "CREATE TABLE IF NOT EXISTS sessions (
                session_id TEXT PRIMARY KEY,
                project_id TEXT NOT NULL,
                created_at TEXT NOT NULL,
                summary TEXT NOT NULL
            );",
            [],
        )?;

        conn.execute(
            "CREATE TABLE IF NOT EXISTS session_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                event_type TEXT NOT NULL,
                description TEXT NOT NULL,
                context_diff TEXT,
                FOREIGN KEY(session_id) REFERENCES sessions(session_id)
            );",
            [],
        )?;

        conn.execute(
            "CREATE TABLE IF NOT EXISTS drift_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                project_id TEXT NOT NULL,
                model_id TEXT NOT NULL,
                query TEXT NOT NULL,
                days_post_freeze INTEGER NOT NULL,
                temporal_risk_score REAL NOT NULL,
                outdated_topics_caught TEXT NOT NULL,
                intervention_type TEXT NOT NULL,
                ground_truth_retrieved TEXT NOT NULL
            );",
            [],
        )?;

        conn.execute(
            "CREATE TABLE IF NOT EXISTS cost_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                query TEXT NOT NULL,
                pruned_tools INTEGER NOT NULL,
                tokens_saved INTEGER NOT NULL,
                cost_saved_usd REAL NOT NULL
            );",
            [],
        )?;

        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS cost_totals_rollup (
                singleton_id INTEGER PRIMARY KEY CHECK (singleton_id = 1),
                archived_queries INTEGER NOT NULL DEFAULT 0,
                archived_pruned_tools INTEGER NOT NULL DEFAULT 0,
                archived_tokens_saved INTEGER NOT NULL DEFAULT 0,
                archived_cost_saved_usd REAL NOT NULL DEFAULT 0.0
            );
            INSERT OR IGNORE INTO cost_totals_rollup (
                singleton_id, archived_queries, archived_pruned_tools, archived_tokens_saved, archived_cost_saved_usd
            ) VALUES (1, 0, 0, 0, 0.0);",
        )?;

        conn.execute(
            "CREATE TABLE IF NOT EXISTS epistemic_trajectories (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                project_id TEXT NOT NULL,
                model_id TEXT NOT NULL,
                query TEXT NOT NULL,
                draft_response TEXT NOT NULL,
                verified_claims_json TEXT NOT NULL,
                contradicted_claims_json TEXT NOT NULL,
                unverified_claims_json TEXT NOT NULL,
                source_evidence_json TEXT NOT NULL,
                hallucination_risk_index REAL NOT NULL,
                intervention_type TEXT NOT NULL
            );",
            [],
        )?;

        conn.execute(
            "CREATE TABLE IF NOT EXISTS post_training_pairs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                project_id TEXT NOT NULL,
                prompt TEXT NOT NULL,
                response TEXT NOT NULL,
                label TEXT NOT NULL,
                kto_weight REAL NOT NULL,
                source_evidence TEXT NOT NULL,
                reward_score REAL NOT NULL
            );",
            [],
        )?;

        conn.execute_batch(
            "CREATE INDEX IF NOT EXISTS idx_sessions_project ON sessions(project_id);
             CREATE INDEX IF NOT EXISTS idx_session_events_session ON session_events(session_id);
             CREATE INDEX IF NOT EXISTS idx_drift_events_project ON drift_events(project_id);
             CREATE INDEX IF NOT EXISTS idx_cost_events_ts ON cost_events(timestamp);
             CREATE INDEX IF NOT EXISTS idx_epistemic_trajectories_project ON epistemic_trajectories(project_id);
             CREATE INDEX IF NOT EXISTS idx_post_training_pairs_project ON post_training_pairs(project_id);",
        )?;

        Ok(())
    }

    pub fn record_session(conn: &Connection, session: &SessionSummary) -> Result<()> {
        let safe_summary = cap_telemetry_text(&session.summary, MAX_TELEMETRY_DIFF_BYTES);
        conn.execute(
            "INSERT INTO sessions (session_id, project_id, created_at, summary)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(session_id) DO UPDATE SET
                 project_id = excluded.project_id,
                 created_at = excluded.created_at,
                 summary = excluded.summary;",
            params![session.session_id, session.project_id, session.created_at, safe_summary],
        )?;
        Ok(())
    }

    pub fn record_event(
        conn: &Connection,
        session_id: &str,
        event_type: &str,
        description: &str,
        context_diff: Option<&str>,
    ) -> Result<i64> {
        let now = chrono::Utc::now().to_rfc3339();
        let inferred_project = session_id
            .strip_prefix("mcp-session:")
            .filter(|s| !s.is_empty())
            .unwrap_or("antigravity-ide");
        let bounded_desc = cap_telemetry_text(description, MAX_TELEMETRY_QUERY_BYTES);
        let bounded_diff = context_diff.map(|d| cap_telemetry_text(d, MAX_TELEMETRY_DIFF_BYTES));
        // Auto-create parent session row so that INNER JOIN in get_recent_events_for_project resolves
        conn.execute(
            "INSERT OR IGNORE INTO sessions (session_id, project_id, created_at, summary)
             VALUES (?1, ?2, ?3, 'Auto-registered session');",
            params![session_id, inferred_project, now],
        )?;
        conn.execute(
            "INSERT INTO session_events (session_id, timestamp, event_type, description, context_diff)
             VALUES (?1, ?2, ?3, ?4, ?5);",
            params![session_id, now, event_type, bounded_desc, bounded_diff],
        )?;
        Ok(conn.last_insert_rowid())
    }

    pub fn record_drift_event(conn: &Connection, event: &DriftEvent) -> Result<i64> {
        let bounded_query = cap_telemetry_text(&event.query, MAX_TELEMETRY_QUERY_BYTES);
        let bounded_topics = cap_telemetry_text(&event.outdated_topics_caught, MAX_TELEMETRY_QUERY_BYTES);
        let bounded_truth = cap_telemetry_text(&event.ground_truth_retrieved, MAX_TELEMETRY_DIFF_BYTES);
        conn.execute(
            "INSERT INTO drift_events 
             (timestamp, project_id, model_id, query, days_post_freeze, temporal_risk_score, outdated_topics_caught, intervention_type, ground_truth_retrieved)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9);",
            params![
                event.timestamp,
                event.project_id,
                event.model_id,
                bounded_query,
                event.days_post_freeze,
                event.temporal_risk_score,
                bounded_topics,
                event.intervention_type,
                bounded_truth
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    pub fn get_recent_drift_events(conn: &Connection, limit: usize) -> Result<Vec<DriftEvent>> {
        let mut stmt = conn.prepare(
            "SELECT id, timestamp, project_id, model_id, query, days_post_freeze, temporal_risk_score, outdated_topics_caught, intervention_type, ground_truth_retrieved
             FROM drift_events
             ORDER BY id DESC
             LIMIT ?1;",
        )?;

        let rows = stmt.query_map(params![limit as i64], |row| {
            Ok(DriftEvent {
                id: row.get(0)?,
                timestamp: row.get(1)?,
                project_id: row.get(2)?,
                model_id: row.get(3)?,
                query: row.get(4)?,
                days_post_freeze: row.get(5)?,
                temporal_risk_score: row.get(6)?,
                outdated_topics_caught: row.get(7)?,
                intervention_type: row.get(8)?,
                ground_truth_retrieved: row.get(9)?,
            })
        })?;

        let mut list = Vec::new();
        for r in rows {
            list.push(r?);
        }
        Ok(list)
    }

    pub fn get_recent_events_for_project(conn: &Connection, project_id: &str, limit: usize) -> Result<Vec<SessionEvent>> {
        let mut stmt = conn.prepare(
            "SELECT e.id, e.session_id, e.timestamp, e.event_type, e.description, e.context_diff
             FROM session_events e
             JOIN sessions s ON e.session_id = s.session_id
             WHERE s.project_id = ?1
             ORDER BY e.id DESC
             LIMIT ?2;",
        )?;

        let rows = stmt.query_map(params![project_id, limit as i64], |row| {
            Ok(SessionEvent {
                id: row.get(0)?,
                session_id: row.get(1)?,
                timestamp: row.get(2)?,
                event_type: row.get(3)?,
                description: row.get(4)?,
                context_diff: row.get(5)?,
            })
        })?;

        let mut events = Vec::new();
        for r in rows {
            events.push(r?);
        }
        Ok(events)
    }

    pub fn record_cost_event(
        conn: &Connection,
        query: &str,
        pruned_tools: usize,
        tokens_saved: usize,
        cost_saved_usd: f64,
    ) -> Result<i64> {
        let now = chrono::Utc::now().to_rfc3339();
        let bounded_query = cap_telemetry_text(query, MAX_TELEMETRY_QUERY_BYTES);
        conn.execute(
            "INSERT INTO cost_events (timestamp, query, pruned_tools, tokens_saved, cost_saved_usd)
             VALUES (?1, ?2, ?3, ?4, ?5);",
            params![now, bounded_query, pruned_tools as i64, tokens_saved as i64, cost_saved_usd],
        )?;
        Ok(conn.last_insert_rowid())
    }

    pub fn get_cost_totals(conn: &Connection) -> Result<(u64, u64, u64, f64)> {
        let mut stmt = conn.prepare(
            "SELECT
                COALESCE((SELECT archived_queries FROM cost_totals_rollup WHERE singleton_id = 1), 0) + COUNT(*),
                COALESCE((SELECT archived_pruned_tools FROM cost_totals_rollup WHERE singleton_id = 1), 0) + COALESCE(SUM(pruned_tools), 0),
                COALESCE((SELECT archived_tokens_saved FROM cost_totals_rollup WHERE singleton_id = 1), 0) + COALESCE(SUM(tokens_saved), 0),
                COALESCE((SELECT archived_cost_saved_usd FROM cost_totals_rollup WHERE singleton_id = 1), 0.0) + COALESCE(SUM(cost_saved_usd), 0.0)
             FROM cost_events;",
        )?;
        let mut rows = stmt.query([])?;
        if let Some(row) = rows.next()? {
            let count: i64 = row.get(0)?;
            let pruned: i64 = row.get(1)?;
            let tokens: i64 = row.get(2)?;
            let cost: f64 = row.get(3)?;
            Ok((count.max(0) as u64, pruned.max(0) as u64, tokens.max(0) as u64, cost.max(0.0)))
        } else {
            Ok((0, 0, 0, 0.0))
        }
    }

    pub fn record_epistemic_trajectory(conn: &Connection, traj: &EpistemicTrajectory) -> Result<i64> {
        let bounded_query = cap_telemetry_text(&traj.query, MAX_TELEMETRY_QUERY_BYTES);
        let bounded_draft = cap_telemetry_text(&traj.draft_response, MAX_TELEMETRY_TEXT_BYTES);
        let bounded_ver = cap_telemetry_text(&traj.verified_claims_json, MAX_TELEMETRY_JSON_BYTES);
        let bounded_con = cap_telemetry_text(&traj.contradicted_claims_json, MAX_TELEMETRY_JSON_BYTES);
        let bounded_unv = cap_telemetry_text(&traj.unverified_claims_json, MAX_TELEMETRY_JSON_BYTES);
        let bounded_src = cap_telemetry_text(&traj.source_evidence_json, MAX_TELEMETRY_JSON_BYTES);
        conn.execute(
            "INSERT INTO epistemic_trajectories
             (timestamp, project_id, model_id, query, draft_response, verified_claims_json, contradicted_claims_json, unverified_claims_json, source_evidence_json, hallucination_risk_index, intervention_type)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11);",
            params![
                traj.timestamp,
                traj.project_id,
                traj.model_id,
                bounded_query,
                bounded_draft,
                bounded_ver,
                bounded_con,
                bounded_unv,
                bounded_src,
                traj.hallucination_risk_index,
                traj.intervention_type,
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    pub fn get_recent_epistemic_trajectories(conn: &Connection, limit: usize) -> Result<Vec<EpistemicTrajectory>> {
        let mut stmt = conn.prepare(
            "SELECT id, timestamp, project_id, model_id, query, draft_response, verified_claims_json, contradicted_claims_json, unverified_claims_json, source_evidence_json, hallucination_risk_index, intervention_type
             FROM epistemic_trajectories
             ORDER BY id DESC
             LIMIT ?1;",
        )?;

        let rows = stmt.query_map(params![limit as i64], |row| {
            Ok(EpistemicTrajectory {
                id: row.get(0)?,
                timestamp: row.get(1)?,
                project_id: row.get(2)?,
                model_id: row.get(3)?,
                query: row.get(4)?,
                draft_response: row.get(5)?,
                verified_claims_json: row.get(6)?,
                contradicted_claims_json: row.get(7)?,
                unverified_claims_json: row.get(8)?,
                source_evidence_json: row.get(9)?,
                hallucination_risk_index: row.get(10)?,
                intervention_type: row.get(11)?,
            })
        })?;

        let mut list = Vec::new();
        for r in rows {
            list.push(r?);
        }
        Ok(list)
    }

    pub fn record_post_training_pair(conn: &Connection, pair: &PostTrainingPair) -> Result<i64> {
        let bounded_prompt = cap_telemetry_text(&pair.prompt, MAX_TELEMETRY_DIFF_BYTES);
        let bounded_resp = cap_telemetry_text(&pair.response, MAX_TELEMETRY_DIFF_BYTES);
        let bounded_ev = cap_telemetry_text(&pair.source_evidence, MAX_TELEMETRY_DIFF_BYTES);
        conn.execute(
            "INSERT INTO post_training_pairs
             (timestamp, project_id, prompt, response, label, kto_weight, source_evidence, reward_score)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8);",
            params![
                pair.timestamp,
                pair.project_id,
                bounded_prompt,
                bounded_resp,
                pair.label,
                pair.kto_weight,
                bounded_ev,
                pair.reward_score,
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    pub fn get_post_training_pairs(conn: &Connection, limit: usize) -> Result<Vec<PostTrainingPair>> {
        let mut stmt = conn.prepare(
            "SELECT id, timestamp, project_id, prompt, response, label, kto_weight, source_evidence, reward_score
             FROM post_training_pairs
             ORDER BY id DESC
             LIMIT ?1;",
        )?;

        let rows = stmt.query_map(params![limit as i64], |row| {
            Ok(PostTrainingPair {
                id: row.get(0)?,
                timestamp: row.get(1)?,
                project_id: row.get(2)?,
                prompt: row.get(3)?,
                response: row.get(4)?,
                label: row.get(5)?,
                kto_weight: row.get(6)?,
                source_evidence: row.get(7)?,
                reward_score: row.get(8)?,
            })
        })?;

        let mut list = Vec::new();
        for r in rows {
            list.push(r?);
        }
        Ok(list)
    }

    /// Prunes append-only telemetry tables transactionally to retain at most `max_rows_per_table`
    /// newest rows each, rolling up pruned `cost_events` into `cost_totals_rollup` so historical
    /// cost/token savings totals never roll back.
    pub fn prune_append_only_tables(
        conn: &Connection,
        max_rows_per_table: usize,
    ) -> Result<RetentionReport> {
        let cap = (max_rows_per_table.clamp(50, 50_000)) as i64;
        conn.execute_batch("SAVEPOINT chronofact_prune_tables;")?;
        let res: Result<RetentionReport> = (|| {
            let drift_events_deleted = conn.execute(
                "DELETE FROM drift_events WHERE id NOT IN (SELECT id FROM drift_events ORDER BY id DESC LIMIT ?1);",
                params![cap],
            )?;
            conn.execute(
                "UPDATE cost_totals_rollup
                 SET archived_queries = archived_queries + (
                         SELECT COUNT(*) FROM cost_events WHERE id NOT IN (SELECT id FROM cost_events ORDER BY id DESC LIMIT ?1)
                     ),
                     archived_pruned_tools = archived_pruned_tools + COALESCE((
                         SELECT SUM(pruned_tools) FROM cost_events WHERE id NOT IN (SELECT id FROM cost_events ORDER BY id DESC LIMIT ?1)
                     ), 0),
                     archived_tokens_saved = archived_tokens_saved + COALESCE((
                         SELECT SUM(tokens_saved) FROM cost_events WHERE id NOT IN (SELECT id FROM cost_events ORDER BY id DESC LIMIT ?1)
                     ), 0),
                     archived_cost_saved_usd = archived_cost_saved_usd + COALESCE((
                         SELECT SUM(cost_saved_usd) FROM cost_events WHERE id NOT IN (SELECT id FROM cost_events ORDER BY id DESC LIMIT ?1)
                     ), 0.0)
                 WHERE singleton_id = 1;",
                params![cap],
            )?;
            let cost_events_deleted = conn.execute(
                "DELETE FROM cost_events WHERE id NOT IN (SELECT id FROM cost_events ORDER BY id DESC LIMIT ?1);",
                params![cap],
            )?;
            let trajectories_deleted = conn.execute(
                "DELETE FROM epistemic_trajectories WHERE id NOT IN (SELECT id FROM epistemic_trajectories ORDER BY id DESC LIMIT ?1);",
                params![cap],
            )?;
            let training_pairs_deleted = conn.execute(
                "DELETE FROM post_training_pairs WHERE id NOT IN (SELECT id FROM post_training_pairs ORDER BY id DESC LIMIT ?1);",
                params![cap],
            )?;
            let session_events_deleted = conn.execute(
                "DELETE FROM session_events WHERE id NOT IN (SELECT id FROM session_events ORDER BY id DESC LIMIT ?1);",
                params![cap],
            )?;
            let orphan_sessions_deleted = conn.execute(
                "DELETE FROM sessions
                 WHERE session_id NOT IN (SELECT DISTINCT session_id FROM session_events)
                   AND rowid NOT IN (SELECT rowid FROM sessions ORDER BY created_at DESC, rowid DESC LIMIT ?1);",
                params![cap],
            )?;

            Ok(RetentionReport {
                drift_events_deleted,
                cost_events_deleted,
                trajectories_deleted,
                training_pairs_deleted,
                session_events_deleted,
                orphan_sessions_deleted,
                stale_entities_deleted: 0,
                wal_checkpointed: false,
                pages_reclaimed: false,
            })
        })();

        match res {
            Ok(report) => {
                conn.execute_batch("RELEASE SAVEPOINT chronofact_prune_tables;")?;
                Ok(report)
            }
            Err(e) => {
                let _ = conn.execute_batch(
                    "ROLLBACK TO SAVEPOINT chronofact_prune_tables; \
                     RELEASE SAVEPOINT chronofact_prune_tables;",
                );
                Err(e)
            }
        }
    }
}
