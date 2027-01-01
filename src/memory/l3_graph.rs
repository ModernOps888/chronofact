use rusqlite::{params, Connection, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectEntity {
    pub id: String,
    pub project_id: String,
    pub entity_name: String,
    pub entity_type: String, // "TECH_STACK", "API_CONTRACT", "ARCHITECTURE_RULE", "DATABASE_SCHEMA", "DATA_MODEL"
    pub definition: String,
    pub version: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EntityRelation {
    pub source_id: String,
    pub target_id: String,
    pub relation_type: String, // "DEPENDS_ON", "IMPLEMENTS", "CONSTRAINS"
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectGraphView {
    pub entities: Vec<ProjectEntity>,
    pub relations: Vec<EntityRelation>,
}

pub struct SemanticEntityGraph;

impl SemanticEntityGraph {
    pub fn init_tables(conn: &Connection) -> Result<()> {
        conn.execute(
            "CREATE TABLE IF NOT EXISTS project_entities (
                id TEXT PRIMARY KEY,
                project_id TEXT NOT NULL,
                entity_name TEXT NOT NULL,
                entity_type TEXT NOT NULL,
                definition TEXT NOT NULL,
                version TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                valid_from TEXT,
                valid_until TEXT,
                superseded_by TEXT
            );",
            [],
        )?;

        // Idempotent migration for existing SQLite databases created prior to temporal supersession
        for col in ["valid_from TEXT", "valid_until TEXT", "superseded_by TEXT"] {
            let _ = conn.execute(&format!("ALTER TABLE project_entities ADD COLUMN {col};"), []);
        }
        let _ = conn.execute(
            "UPDATE project_entities SET valid_from = updated_at WHERE valid_from IS NULL;",
            [],
        );

        conn.execute(
            "CREATE TABLE IF NOT EXISTS entity_relations (
                source_id TEXT NOT NULL,
                target_id TEXT NOT NULL,
                relation_type TEXT NOT NULL,
                PRIMARY KEY (source_id, target_id, relation_type),
                FOREIGN KEY(source_id) REFERENCES project_entities(id),
                FOREIGN KEY(target_id) REFERENCES project_entities(id)
            );",
            [],
        )?;

        // Index on project_id and entity_relations target_id
        conn.execute_batch(
            "CREATE INDEX IF NOT EXISTS idx_entities_project ON project_entities(project_id);
             CREATE INDEX IF NOT EXISTS idx_entity_relations_target ON entity_relations(target_id);",
        )?;

        Ok(())
    }

    pub fn upsert_entity(conn: &Connection, entity: &ProjectEntity) -> Result<()> {
        conn.execute(
            "INSERT INTO project_entities 
             (id, project_id, entity_name, entity_type, definition, version, updated_at, valid_from, valid_until, superseded_by)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7, NULL, NULL)
             ON CONFLICT(id) DO UPDATE SET
                 project_id = excluded.project_id,
                 entity_name = excluded.entity_name,
                 entity_type = excluded.entity_type,
                 definition = excluded.definition,
                 version = excluded.version,
                 updated_at = excluded.updated_at,
                 valid_from = COALESCE(project_entities.valid_from, excluded.updated_at),
                 valid_until = NULL,
                 superseded_by = NULL;",
            params![
                entity.id,
                entity.project_id,
                entity.entity_name,
                entity.entity_type,
                entity.definition,
                entity.version,
                entity.updated_at
            ],
        )?;
        Ok(())
    }

    /// Tombstones a superseded entity (matched by exact `id`, `<project_id>:<slug>`, or case-insensitive
    /// `entity_name` within `project_id`) so active queries never suffer stale `v1` ghosting while
    /// historical `as_of` point-in-time queries still retrieve the immutable prior version.
    pub fn supersede_entity(
        conn: &Connection,
        project_id: &str,
        target_id_or_name: &str,
        superseded_by_id: &str,
        tombstoned_at: &str,
    ) -> Result<usize> {
        let trimmed = target_id_or_name.trim();
        if trimmed.is_empty() {
            return Ok(0);
        }
        let slug_id = format!(
            "{}:{}",
            project_id.trim(),
            trimmed.to_lowercase().replace(' ', "_")
        );
        conn.execute(
            "UPDATE project_entities
             SET valid_until = ?1,
                 superseded_by = ?2
             WHERE project_id = ?3
               AND id != ?2
               AND superseded_by IS NULL
               AND (id = ?4 OR id = ?5 OR LOWER(entity_name) = LOWER(?4));",
            params![tombstoned_at, superseded_by_id, project_id.trim(), trimmed, slug_id],
        )
    }

    pub fn link_entities(
        conn: &Connection,
        source_id: &str,
        target_id: &str,
        relation_type: &str,
    ) -> Result<()> {
        conn.execute(
            "INSERT OR IGNORE INTO entity_relations (source_id, target_id, relation_type)
             VALUES (?1, ?2, ?3);",
            params![source_id, target_id, relation_type],
        )?;
        Ok(())
    }

    pub fn query_entities_by_text(
        conn: &Connection,
        project_id: &str,
        query: &str,
    ) -> Result<Vec<ProjectEntity>> {
        Self::query_entities_as_of(conn, project_id, query, None)
    }

    /// Queries L3 entities for `project_id`. When `as_of` is `None`, returns only currently active
    /// (non-superseded) entities. When `as_of` (`YYYY-MM-DD` or RFC3339) is supplied, returns the
    /// exact historical snapshot valid at that point in time.
    pub fn query_entities_as_of(
        conn: &Connection,
        project_id: &str,
        query: &str,
        as_of: Option<&str>,
    ) -> Result<Vec<ProjectEntity>> {
        let escaped = query
            .replace('\\', "\\\\")
            .replace('%', "\\%")
            .replace('_', "\\_");
        let pattern = format!("%{}%", escaped);
        let as_of_cutoff = as_of
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .and_then(parse_as_of_timestamp);

        let mut stmt = conn.prepare(
            "SELECT id, project_id, entity_name, entity_type, definition, version, updated_at, valid_from, valid_until, superseded_by
             FROM project_entities
             WHERE project_id = ?1 AND (entity_name LIKE ?2 ESCAPE '\\' OR definition LIKE ?2 ESCAPE '\\')
             ORDER BY updated_at DESC;",
        )?;

        let rows = stmt.query_map(params![project_id, pattern], |row| {
            let entity = ProjectEntity {
                id: row.get(0)?,
                project_id: row.get(1)?,
                entity_name: row.get(2)?,
                entity_type: row.get(3)?,
                definition: row.get(4)?,
                version: row.get(5)?,
                updated_at: row.get(6)?,
            };
            let vf: Option<String> = row.get(7)?;
            let vu: Option<String> = row.get(8)?;
            let sup: Option<String> = row.get(9)?;
            Ok((entity, vf, vu, sup))
        })?;

        let mut entities = Vec::new();
        for r in rows {
            let (entity, vf, vu, sup) = r?;
            let is_active = if let Some(target_dt) = as_of_cutoff {
                let from_ok = vf
                    .as_deref()
                    .or(Some(entity.updated_at.as_str()))
                    .and_then(parse_as_of_timestamp)
                    .map(|dt| dt <= target_dt)
                    .unwrap_or(true);
                let until_ok = vu
                    .as_deref()
                    .and_then(parse_as_of_timestamp)
                    .map(|dt| target_dt < dt)
                    .unwrap_or(true);
                from_ok && until_ok
            } else {
                sup.is_none() && vu.is_none()
            };
            if is_active {
                entities.push(entity);
            }
        }
        Ok(entities)
    }

    pub fn get_project_graph(conn: &Connection, project_id: &str) -> Result<ProjectGraphView> {
        let mut stmt_entities = conn.prepare(
            "SELECT id, project_id, entity_name, entity_type, definition, version, updated_at
             FROM project_entities
             WHERE project_id = ?1 AND superseded_by IS NULL AND valid_until IS NULL;",
        )?;

        let entities_rows = stmt_entities.query_map(params![project_id], |row| {
            Ok(ProjectEntity {
                id: row.get(0)?,
                project_id: row.get(1)?,
                entity_name: row.get(2)?,
                entity_type: row.get(3)?,
                definition: row.get(4)?,
                version: row.get(5)?,
                updated_at: row.get(6)?,
            })
        })?;

        let mut entities = Vec::new();
        for r in entities_rows {
            entities.push(r?);
        }

        let mut stmt_rel = conn.prepare(
            "SELECT r.source_id, r.target_id, r.relation_type
             FROM entity_relations r
             JOIN project_entities e ON r.source_id = e.id
             WHERE e.project_id = ?1;",
        )?;

        let rel_rows = stmt_rel.query_map(params![project_id], |row| {
            Ok(EntityRelation {
                source_id: row.get(0)?,
                target_id: row.get(1)?,
                relation_type: row.get(2)?,
            })
        })?;

        let mut relations = Vec::new();
        for r in rel_rows {
            relations.push(r?);
        }

        Ok(ProjectGraphView { entities, relations })
    }

    /// Removes a specific entity by ID (and any incident graph edges) to clear wrong or superseded facts.
    pub fn delete_entity(conn: &Connection, entity_id: &str) -> Result<usize> {
        Self::delete_entity_scoped(conn, entity_id, None)
    }

    /// Removes a specific entity by ID, optionally scoped to `project_id` so one project cannot delete another project's entity.
    pub fn delete_entity_scoped(
        conn: &Connection,
        entity_id: &str,
        project_id: Option<&str>,
    ) -> Result<usize> {
        if let Some(pid) = project_id {
            let matches_proj: i64 = conn.query_row(
                "SELECT COUNT(*) FROM project_entities WHERE id = ?1 AND project_id = ?2;",
                params![entity_id, pid],
                |row| row.get(0),
            )?;
            if matches_proj == 0 {
                return Ok(0);
            }
        }
        conn.execute(
            "DELETE FROM entity_relations WHERE source_id = ?1 OR target_id = ?1;",
            params![entity_id],
        )?;
        conn.execute(
            "DELETE FROM project_entities WHERE id = ?1;",
            params![entity_id],
        )
    }

    /// Prunes stale `project_entities` whose `updated_at` RFC3339 timestamp is older than `max_age_days` (`> 0`).
    /// Parses timestamps with `chrono::DateTime::parse_from_rfc3339` (preventing timezone-offset string misordering)
    /// and removes dangling graph edges so foreign-key invariants stay intact.
    pub fn prune_stale_entities(
        conn: &Connection,
        project_id: Option<&str>,
        max_age_days: i64,
    ) -> Result<usize> {
        if max_age_days <= 0 {
            return Err(rusqlite::Error::InvalidParameterName(
                "stale_entity_days must be a positive integer (> 0)".to_string(),
            ));
        }
        let cutoff_dt = chrono::Utc::now() - chrono::Duration::days(max_age_days);
        let is_timestamp_stale = |ts: &str| -> bool {
            chrono::DateTime::parse_from_rfc3339(ts)
                .map(|dt| dt.with_timezone(&chrono::Utc) < cutoff_dt)
                .unwrap_or(false)
        };

        let mut stale_ids: Vec<String> = Vec::new();
        if let Some(pid) = project_id {
            let mut stmt = conn.prepare(
                "SELECT id, updated_at FROM project_entities WHERE project_id = ?1;",
            )?;
            let rows = stmt.query_map(params![pid], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })?;
            for r in rows {
                let (id, ts) = r?;
                if is_timestamp_stale(&ts) {
                    stale_ids.push(id);
                }
            }
        } else {
            let mut stmt = conn.prepare("SELECT id, updated_at FROM project_entities;")?;
            let rows = stmt.query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })?;
            for r in rows {
                let (id, ts) = r?;
                if is_timestamp_stale(&ts) {
                    stale_ids.push(id);
                }
            }
        }

        let mut deleted = 0usize;
        for id in stale_ids {
            deleted += Self::delete_entity(conn, &id)?;
        }
        Ok(deleted)
    }
}

fn parse_as_of_timestamp(raw: &str) -> Option<chrono::DateTime<chrono::Utc>> {
    let trimmed = raw.trim();
    if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(trimmed) {
        return Some(dt.with_timezone(&chrono::Utc));
    }
    if let Ok(date) = chrono::NaiveDate::parse_from_str(trimmed, "%Y-%m-%d") {
        // End-of-day inclusive when a bare YYYY-MM-DD calendar date is passed
        let ndt = date.and_hms_opt(23, 59, 59)?;
        return Some(chrono::DateTime::<chrono::Utc>::from_naive_utc_and_offset(
            ndt,
            chrono::Utc,
        ));
    }
    None
}
