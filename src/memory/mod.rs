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
pub const DEFAULT_MAINTENANCE_INTERVAL_SECS: u64 = 6 * 3_600;
const AMORTIZED_PRUNE_WRITE_INTERVAL: usize = 250;

use rusqlite::Connection;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Clone)]
pub struct MemoryEngine {
    conn: Arc<Mutex<Connection>>,
    writes_since_prune: Arc<AtomicUsize>,
}

impl MemoryEngine {
    pub fn new_in_memory() -> Result<Self, rusqlite::Error> {
        let conn = Connection::open_in_memory()?;
        let _ = conn.busy_timeout(Duration::from_millis(5000));
        let _ = conn.execute_batch(
            "PRAGMA auto_vacuum = INCREMENTAL; \
             PRAGMA foreign_keys = ON; \
             PRAGMA busy_timeout = 5000; \
             PRAGMA temp_store = MEMORY;",
        );
        EpisodicLedger::init_tables(&conn)?;
        SemanticEntityGraph::init_tables(&conn)?;
        let _ = EpisodicLedger::prune_append_only_tables(&conn, DEFAULT_MAX_TELEMETRY_ROWS);
        let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
        let _ = Self::reclaim_freelist_pages(&conn);
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            writes_since_prune: Arc::new(AtomicUsize::new(0)),
        })
    }

    pub fn open<P: AsRef<Path>>(path: P) -> Result<Self, rusqlite::Error> {
        let conn = Connection::open(path)?;
        let _ = conn.busy_timeout(Duration::from_millis(5000));
        let _ = conn.execute_batch(
            "PRAGMA auto_vacuum = INCREMENTAL; \
             PRAGMA journal_mode=WAL; \
             PRAGMA busy_timeout=5000; \
             PRAGMA synchronous=NORMAL; \
             PRAGMA foreign_keys=ON; \
             PRAGMA cache_size=-64000; \
             PRAGMA temp_store=MEMORY; \
             PRAGMA wal_autocheckpoint=1000;",
        );
        EpisodicLedger::init_tables(&conn)?;
        SemanticEntityGraph::init_tables(&conn)?;
        // Startup retention hygiene: cap append-only telemetry tables, upgrade legacy auto_vacuum=0 DBs,
        // reclaim freelist pages, and truncate WAL file.
        let _ = EpisodicLedger::prune_append_only_tables(&conn, DEFAULT_MAX_TELEMETRY_ROWS);
        let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
        let _ = Self::reclaim_freelist_pages(&conn);
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            writes_since_prune: Arc::new(AtomicUsize::new(0)),
        })
    }

    /// Reclaims deleted SQLite freelist pages back to the OS filesystem and permanently upgrades
    /// legacy `auto_vacuum = 0` (`NONE`) file-backed databases via a one-time `VACUUM` regardless
    /// of whether `freelist_count` reached 128 pages.
    fn reclaim_freelist_pages(conn: &Connection) -> bool {
        let auto_vac: i64 = conn
            .query_row("PRAGMA auto_vacuum;", [], |r| r.get(0))
            .unwrap_or(0);
        let freelist: i64 = conn
            .query_row("PRAGMA freelist_count;", [], |r| r.get(0))
            .unwrap_or(0);
        let is_file_backed = conn
            .query_row("PRAGMA database_list;", [], |r| r.get::<_, String>(2))
            .map(|p| !p.is_empty())
            .unwrap_or(false);

        let reclaimed = if auto_vac == 2 {
            if freelist <= 0 {
                return false;
            }
            conn.prepare("PRAGMA incremental_vacuum;")
                .and_then(|mut stmt| {
                    let mut rows = stmt.query([])?;
                    while rows.next()?.is_some() {}
                    Ok(())
                })
                .is_ok()
        } else if is_file_backed {
            let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
            conn.execute_batch("PRAGMA auto_vacuum = INCREMENTAL; VACUUM;")
                .is_ok()
        } else {
            false
        };
        if reclaimed {
            let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
        }
        reclaimed
    }

    fn maybe_amortized_prune(&self, conn: &Connection) {
        let count = self.writes_since_prune.fetch_add(1, Ordering::Relaxed) + 1;
        if count >= AMORTIZED_PRUNE_WRITE_INTERVAL {
            self.writes_since_prune.store(0, Ordering::Relaxed);
            if EpisodicLedger::prune_append_only_tables(conn, DEFAULT_MAX_TELEMETRY_ROWS).is_ok() {
                let _ = Self::reclaim_freelist_pages(conn);
            }
        }
    }

    /// Spawns a periodic background retention loop for long-running HTTP and MCP daemons so
    /// append-only telemetry tables, orphaned sessions, WAL journals, and freelist pages stay
    /// bounded across multi-week uptimes without requiring restarts.
    pub fn spawn_periodic_maintenance(
        engine: Arc<Self>,
        interval: Duration,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            // Skip immediate tick because `MemoryEngine::open` already prunes at startup.
            ticker.tick().await;
            loop {
                ticker.tick().await;
                let _ = engine
                    .run_blocking(|mem| {
                        mem.prune_maintenance(DEFAULT_MAX_TELEMETRY_ROWS, None, None, None)
                    })
                    .await;
            }
        })
    }

    fn get_conn(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Offloads synchronous SQLite execution onto Tokio's blocking threadpool so async HTTP and MCP
    /// worker threads never block on mutex contention or WAL checkpoints.
    pub async fn run_blocking<T, F>(&self, op: F) -> Result<T, rusqlite::Error>
    where
        T: Send + 'static,
        F: FnOnce(MemoryEngine) -> Result<T, rusqlite::Error> + Send + 'static,
    {
        let engine = self.clone();
        tokio::task::spawn_blocking(move || op(engine))
            .await
            .map_err(|e| rusqlite::Error::InvalidParameterName(format!("SQLite blocking task failed: {}", e)))?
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
            let id = EpisodicLedger::record_event(&conn, session_id, event_type, description, diff)?;
            self.maybe_amortized_prune(&conn);
            Ok(id)
        })
    }

    pub fn upsert_entity(&self, entity: &ProjectEntity) -> Result<(), rusqlite::Error> {
        with_busy_retry(|| {
            let conn = self.get_conn();
            SemanticEntityGraph::upsert_entity(&conn, entity)
        })
    }

    pub fn upsert_entity_with_supersession(
        &self,
        entity: &ProjectEntity,
        supersedes: Option<&str>,
    ) -> Result<usize, rusqlite::Error> {
        with_busy_retry(|| {
            let conn = self.get_conn();
            SemanticEntityGraph::upsert_entity(&conn, entity)?;
            if let Some(target) = supersedes.map(str::trim).filter(|s| !s.is_empty()) {
                SemanticEntityGraph::supersede_entity(
                    &conn,
                    &entity.project_id,
                    target,
                    &entity.id,
                    &entity.updated_at,
                )
            } else {
                Ok(0)
            }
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

    pub fn query_entities_as_of(
        &self,
        project_id: &str,
        query: &str,
        as_of: Option<&str>,
    ) -> Result<Vec<ProjectEntity>, rusqlite::Error> {
        with_busy_retry(|| {
            let conn = self.get_conn();
            SemanticEntityGraph::query_entities_as_of(&conn, project_id, query, as_of)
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

    pub fn get_dossier_as_of(
        &self,
        project_id: &str,
        query: Option<&str>,
        as_of: Option<&str>,
    ) -> Result<ProjectDossier, rusqlite::Error> {
        with_busy_retry(|| {
            let conn = self.get_conn();
            DossierCompiler::compile_as_of(&conn, project_id, query, as_of)
        })
    }

    pub fn record_drift_event(&self, event: &DriftEvent) -> Result<i64, rusqlite::Error> {
        with_busy_retry(|| {
            let conn = self.get_conn();
            let id = EpisodicLedger::record_drift_event(&conn, event)?;
            self.maybe_amortized_prune(&conn);
            Ok(id)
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
            let id = EpisodicLedger::record_epistemic_trajectory(&conn, traj)?;
            self.maybe_amortized_prune(&conn);
            Ok(id)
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
            let id = EpisodicLedger::record_post_training_pair(&conn, pair)?;
            self.maybe_amortized_prune(&conn);
            Ok(id)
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
            let id = EpisodicLedger::record_cost_event(&conn, query, pruned_tools, tokens_saved, cost_saved_usd)?;
            self.maybe_amortized_prune(&conn);
            Ok(id)
        })
    }

    pub fn get_cost_totals(&self) -> Result<(u64, u64, u64, f64), rusqlite::Error> {
        with_busy_retry(|| {
            let conn = self.get_conn();
            EpisodicLedger::get_cost_totals(&conn)
        })
    }

    /// Runs bounded transactional retention pruning on append-only telemetry tables (rolling up
    /// pruned cost totals so `get_cost_totals()` never decreases), optional entity deletion or
    /// stale-entity pruning, and checkpoints/truncates the SQLite WAL file.
    pub fn prune_maintenance(
        &self,
        max_rows_per_table: usize,
        project_id: Option<&str>,
        entity_id: Option<&str>,
        stale_entity_days: Option<i64>,
    ) -> Result<RetentionReport, rusqlite::Error> {
        if let Some(days) = stale_entity_days {
            if days <= 0 {
                return Err(rusqlite::Error::InvalidParameterName(
                    "stale_entity_days must be a positive integer (> 0)".to_string(),
                ));
            }
        }
        with_busy_retry(|| {
            let conn = self.get_conn();
            conn.execute_batch("SAVEPOINT chronofact_prune_maintenance;")?;
            let tx_res: Result<RetentionReport, rusqlite::Error> = (|| {
                let mut report = EpisodicLedger::prune_append_only_tables(&conn, max_rows_per_table)?;
                if let Some(eid) = entity_id.map(str::trim).filter(|s| !s.is_empty()) {
                    report.stale_entities_deleted +=
                        SemanticEntityGraph::delete_entity_scoped(&conn, eid, project_id)?;
                }
                if let Some(days) = stale_entity_days {
                    report.stale_entities_deleted +=
                        SemanticEntityGraph::prune_stale_entities(&conn, project_id, days)?;
                }
                Ok(report)
            })();
            match tx_res {
                Ok(mut report) => {
                    conn.execute_batch("RELEASE SAVEPOINT chronofact_prune_maintenance;")?;
                    report.wal_checkpointed =
                        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);").is_ok();
                    report.pages_reclaimed = Self::reclaim_freelist_pages(&conn);
                    Ok(report)
                }
                Err(e) => {
                    let _ = conn.execute_batch(
                        "ROLLBACK TO SAVEPOINT chronofact_prune_maintenance; \
                         RELEASE SAVEPOINT chronofact_prune_maintenance;",
                    );
                    Err(e)
                }
            }
        })
    }
}

/// Executes a database operation with bounded exponential backoff on transient SQLite busy / lock
/// errors on top of SQLite's native 5,000 ms `busy_timeout`.
pub fn with_busy_retry<T, F>(mut op: F) -> Result<T, rusqlite::Error>
where
    F: FnMut() -> Result<T, rusqlite::Error>,
{
    const MAX_RETRIES: usize = 6;
    const BASE_BACKOFF_MS: u64 = 15;

    let mut attempt = 0;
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
                    std::thread::sleep(Duration::from_millis(backoff_ms));
                } else {
                    return Err(e);
                }
            }
        }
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

        // Cumulative cost totals must NEVER roll back when cost_events is pruned to 50 rows!
        let (tot_queries, tot_pruned, tot_tokens, tot_usd) = engine.get_cost_totals().unwrap();
        assert_eq!(tot_queries, 70);
        assert_eq!(tot_pruned, 140);
        assert_eq!(tot_tokens, 7_000);
        assert!((tot_usd - 0.70).abs() < 1e-6);

        // Zero or negative stale_entity_days must be rejected
        assert!(engine.prune_maintenance(50, Some("demo"), None, Some(0)).is_err());
        assert!(engine.prune_maintenance(50, Some("demo"), None, Some(-5)).is_err());

        let graph = engine.get_project_graph("demo").unwrap();
        assert_eq!(graph.entities.len(), 1);
        assert_eq!(graph.entities[0].id, "demo:fresh_fact");
    }

    #[test]
    fn prune_maintenance_deletes_orphan_sessions_and_shrinks_db_file_on_disk() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let db_path = tmp.path().to_path_buf();
        let engine = MemoryEngine::open(&db_path).unwrap();

        let big_payload = "x".repeat(4_096);
        for i in 0..250 {
            let sid = format!("ephemeral-mcp-session-{i:04}");
            engine
                .record_session(&SessionSummary {
                    session_id: sid.clone(),
                    project_id: "bloat-audit".to_string(),
                    created_at: format!("2026-01-01T00:00:{:02}Z", i % 60),
                    summary: big_payload.clone(),
                })
                .unwrap();
            if i >= 220 {
                // Only the last 30 sessions still have live events
                engine
                    .record_event(&sid, "DECISION", &big_payload, None)
                    .unwrap();
            }
        }

        // Checkpoint WAL so pre-prune file size reflects persisted SQLite pages
        {
            let conn = engine.get_conn();
            conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
                .unwrap();
        }
        let size_before = std::fs::metadata(&db_path).unwrap().len();
        assert!(
            size_before > 500_000,
            "Expected populated DB > 500 KB before prune, got {size_before}"
        );

        // Retain at most 50 rows per table: 220 older sessions have 0 events, so 200 orphan
        // sessions beyond the 50-row cap must be pruned and disk pages returned via incremental_vacuum.
        let report = engine.prune_maintenance(50, None, None, None).unwrap();
        assert!(
            report.orphan_sessions_deleted >= 180,
            "Expected orphan sessions to be pruned, got {}",
            report.orphan_sessions_deleted
        );
        assert!(
            report.pages_reclaimed,
            "Expected SQLite freelist pages to be reclaimed to disk"
        );

        let size_after = std::fs::metadata(&db_path).unwrap().len();
        assert!(
            size_after < size_before / 2,
            "Expected DB file size on disk to shrink by >50% (before={size_before}, after={size_after})"
        );
    }
}

