pub mod calibrator;
pub mod dossier;
pub mod l1_buffer;
pub mod l2_ledger;
pub mod l3_graph;

pub use calibrator::{is_memory_relevant, EmbeddingProfile, EmbeddingProvider, MemoryCalibrator};
pub use dossier::{DossierCompiler, ProjectDossier};
pub use l1_buffer::{ChatMessage, WorkingBuffer};
pub use l2_ledger::{
    DriftEvent, EpisodicLedger, EpistemicTrajectory, PostTrainingPair, RetentionReport,
    SessionEvent, SessionSummary,
};
pub use l3_graph::{EntityRelation, ProjectEntity, ProjectGraphView, SemanticEntityGraph};

pub const DEFAULT_MAX_TELEMETRY_ROWS: usize = 2_000;

use rusqlite::Connection;
use std::path::Path;
use std::sync::{Arc, Condvar, Mutex};

#[derive(Clone)]
pub struct MemoryEngine {
    conn: Arc<Mutex<Connection>>,
}

impl MemoryEngine {
    pub fn new_in_memory() -> Result<Self, rusqlite::Error> {
        let conn = Connection::open_in_memory()?;
        let _ = conn.execute_batch(
            "PRAGMA foreign_keys = ON; \
             PRAGMA busy_timeout = 100; \
             PRAGMA temp_store = MEMORY;",
        );
        EpisodicLedger::init_tables(&conn)?;
        SemanticEntityGraph::init_tables(&conn)?;
        // Startup retention hygiene: cap append-only telemetry tables & truncate WAL file
        let _ = EpisodicLedger::prune_append_only_tables(&conn, DEFAULT_MAX_TELEMETRY_ROWS);
        let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    pub fn open<P: AsRef<Path>>(path: P) -> Result<Self, rusqlite::Error> {
        let conn = Connection::open(path)?;
        let _ = conn.execute_batch(
            "PRAGMA journal_mode=WAL; \
             PRAGMA busy_timeout=100; \
             PRAGMA synchronous=NORMAL; \
             PRAGMA foreign_keys=ON; \
             PRAGMA cache_size=-64000; \
             PRAGMA temp_store=MEMORY; \
             PRAGMA wal_autocheckpoint=1000;",
        );
        EpisodicLedger::init_tables(&conn)?;
        SemanticEntityGraph::init_tables(&conn)?;
        // Startup retention hygiene: cap append-only telemetry tables & truncate WAL file
        let _ = EpisodicLedger::prune_append_only_tables(&conn, DEFAULT_MAX_TELEMETRY_ROWS);
        let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    fn get_conn(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn record_session(&self, session: &SessionSummary) -> Result<(), rusqlite::Error> {
        with_busy_retry(|| {
            let conn = self.get_conn();
            EpisodicLedger::record_session(&conn, session)
        })
    }

    pub fn record_event(
        &self,
        session_id: &str,
        event_type: &str,
        description: &str,
        diff: Option<&str>,
    ) -> Result<i64, rusqlite::Error> {
        with_busy_retry(|| {
            let conn = self.get_conn();
            EpisodicLedger::record_event(&conn, session_id, event_type, description, diff)
        })
    }

    pub fn upsert_entity(&self, entity: &ProjectEntity) -> Result<(), rusqlite::Error> {
        with_busy_retry(|| {
            let conn = self.get_conn();
            SemanticEntityGraph::upsert_entity(&conn, entity)
        })
    }

    pub fn link_entities(&self, source_id: &str, target_id: &str, relation: &str) -> Result<(), rusqlite::Error> {
        with_busy_retry(|| {
            let conn = self.get_conn();
            SemanticEntityGraph::link_entities(&conn, source_id, target_id, relation)
        })
    }

    pub fn query_entities(&self, project_id: &str, query: &str) -> Result<Vec<ProjectEntity>, rusqlite::Error> {
        with_busy_retry(|| {
            let conn = self.get_conn();
            SemanticEntityGraph::query_entities_by_text(&conn, project_id, query)
        })
    }

    pub fn get_project_graph(&self, project_id: &str) -> Result<ProjectGraphView, rusqlite::Error> {
        with_busy_retry(|| {
            let conn = self.get_conn();
            SemanticEntityGraph::get_project_graph(&conn, project_id)
        })
    }

    pub fn get_dossier(&self, project_id: &str) -> Result<ProjectDossier, rusqlite::Error> {
        with_busy_retry(|| {
            let conn = self.get_conn();
            DossierCompiler::compile(&conn, project_id, None)
        })
    }

    pub fn get_relevant_dossier(&self, project_id: &str, query: &str) -> Result<ProjectDossier, rusqlite::Error> {
        with_busy_retry(|| {
            let conn = self.get_conn();
            DossierCompiler::compile(&conn, project_id, Some(query))
        })
    }

    pub fn record_drift_event(&self, event: &DriftEvent) -> Result<i64, rusqlite::Error> {
        with_busy_retry(|| {
            let conn = self.get_conn();
            EpisodicLedger::record_drift_event(&conn, event)
        })
    }

    pub fn get_drift_events(&self, limit: usize) -> Result<Vec<DriftEvent>, rusqlite::Error> {
        with_busy_retry(|| {
            let conn = self.get_conn();
            EpisodicLedger::get_recent_drift_events(&conn, limit)
        })
    }

    pub fn record_epistemic_trajectory(&self, traj: &EpistemicTrajectory) -> Result<i64, rusqlite::Error> {
        with_busy_retry(|| {
            let conn = self.get_conn();
            EpisodicLedger::record_epistemic_trajectory(&conn, traj)
        })
    }

    pub fn get_epistemic_trajectories(&self, limit: usize) -> Result<Vec<EpistemicTrajectory>, rusqlite::Error> {
        with_busy_retry(|| {
            let conn = self.get_conn();
            EpisodicLedger::get_recent_epistemic_trajectories(&conn, limit)
        })
    }

    pub fn record_post_training_pair(&self, pair: &PostTrainingPair) -> Result<i64, rusqlite::Error> {
        with_busy_retry(|| {
            let conn = self.get_conn();
            EpisodicLedger::record_post_training_pair(&conn, pair)
        })
    }

    pub fn get_post_training_pairs(&self, limit: usize) -> Result<Vec<PostTrainingPair>, rusqlite::Error> {
        with_busy_retry(|| {
            let conn = self.get_conn();
            EpisodicLedger::get_post_training_pairs(&conn, limit)
        })
    }

    pub fn record_cost_event(
        &self,
        query: &str,
        pruned_tools: usize,
        tokens_saved: usize,
        cost_saved_usd: f64,
    ) -> Result<i64, rusqlite::Error> {
        with_busy_retry(|| {
            let conn = self.get_conn();
            EpisodicLedger::record_cost_event(&conn, query, pruned_tools, tokens_saved, cost_saved_usd)
        })
    }

    pub fn get_cost_totals(&self) -> Result<(u64, u64, u64, f64), rusqlite::Error> {
        with_busy_retry(|| {
            let conn = self.get_conn();
            EpisodicLedger::get_cost_totals(&conn)
        })
    }

    /// Runs bounded retention pruning on append-only telemetry tables, optional entity deletion
    /// or stale-entity pruning, and checkpoints/truncates the SQLite WAL file.
    pub fn prune_maintenance(
        &self,
        max_rows_per_table: usize,
        project_id: Option<&str>,
        entity_id: Option<&str>,
        stale_entity_days: Option<i64>,
    ) -> Result<RetentionReport, rusqlite::Error> {
        with_busy_retry(|| {
            let conn = self.get_conn();
            let mut report = EpisodicLedger::prune_append_only_tables(&conn, max_rows_per_table)?;
            if let Some(eid) = entity_id.map(str::trim).filter(|s| !s.is_empty()) {
                report.stale_entities_deleted += SemanticEntityGraph::delete_entity(&conn, eid)?;
            }
            if let Some(days) = stale_entity_days {
                report.stale_entities_deleted +=
                    SemanticEntityGraph::prune_stale_entities(&conn, project_id, days)?;
            }
            report.wal_checkpointed = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);").is_ok();
            Ok(report)
        })
    }
}

#[cfg(test)]
mod retention_tests {
    use super::*;

    #[test]
    fn bounded_retention_prunes_telemetry_and_deletes_poisoned_entities() {
        let engine = MemoryEngine::new_in_memory().unwrap();
        for i in 0..70 {
            engine
                .record_cost_event(&format!("q-{i}"), 2, 100, 0.01)
                .unwrap();
        }
        let stale = ProjectEntity {
            id: "demo:stale_fact".to_string(),
            project_id: "demo".to_string(),
            entity_name: "stale_fact".to_string(),
            entity_type: "ARCHITECTURE_RULE".to_string(),
            definition: "outdated decision".to_string(),
            version: "1.0".to_string(),
            updated_at: "2024-01-01T00:00:00Z".to_string(),
        };
        let fresh = ProjectEntity {
            id: "demo:fresh_fact".to_string(),
            project_id: "demo".to_string(),
            entity_name: "fresh_fact".to_string(),
            entity_type: "ARCHITECTURE_RULE".to_string(),
            definition: "current verified decision".to_string(),
            version: "2.0".to_string(),
            updated_at: chrono::Utc::now().to_rfc3339(),
        };
        engine.upsert_entity(&stale).unwrap();
        engine.upsert_entity(&fresh).unwrap();
        engine
            .link_entities(&stale.id, &fresh.id, "DEPENDS_ON")
            .unwrap();

        let report = engine
            .prune_maintenance(50, Some("demo"), None, Some(180))
            .unwrap();
        assert_eq!(report.cost_events_deleted, 20);
        assert_eq!(report.stale_entities_deleted, 1);

        let graph = engine.get_project_graph("demo").unwrap();
        assert_eq!(graph.entities.len(), 1);
        assert_eq!(graph.entities[0].id, "demo:fresh_fact");
    }
}

/// Executes a database operation with exponential backoff on SQLite busy / lock errors,
/// ensuring resilient concurrency during burst multi-tenant writes.
pub fn with_busy_retry<T, F>(mut op: F) -> Result<T, rusqlite::Error>
where
    F: FnMut() -> Result<T, rusqlite::Error>,
{
    const MAX_RETRIES: usize = 6;
    const BASE_BACKOFF_MS: u64 = 20;

    let mut attempt = 0;
    let wait_cell = (Mutex::new(()), Condvar::new());
    loop {
        match op() {
            Ok(val) => return Ok(val),
            Err(e) => {
                let is_busy = match &e {
                    rusqlite::Error::SqliteFailure(ffi_err, _) => {
                        ffi_err.code == rusqlite::ErrorCode::DatabaseBusy
                            || ffi_err.code == rusqlite::ErrorCode::DatabaseLocked
                    }
                    _ => false,
                };

                if is_busy && attempt < MAX_RETRIES {
                    attempt += 1;
                    let backoff_ms = BASE_BACKOFF_MS * (1 << (attempt - 1));
                    if let Ok(guard) = wait_cell.0.lock() {
                        let _ = wait_cell
                            .1
                            .wait_timeout(guard, std::time::Duration::from_millis(backoff_ms));
                    }
                } else {
                    return Err(e);
                }
            }
        }
    }
}

