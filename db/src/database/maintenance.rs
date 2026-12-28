//! SQLite maintenance and integrity checks for SQLx-owned connections.

use sqlx::{Connection, Row, SqliteConnection};
use std::collections::BTreeSet;
#[cfg(target_os = "linux")]
use std::path::Path;
use std::time::Instant;

const BULK_CACHE_MIN_KIB: u64 = 8 * 1024;
const BULK_CACHE_MAX_KIB: u64 = 256 * 1024;
const BULK_CACHE_FALLBACK_KIB: u64 = 64 * 1024;
const BULK_CACHE_AVAILABLE_MEMORY_DIVISOR: u64 = 16;

fn bulk_cache_size_kib() -> u64 {
    bulk_cache_size_kib_for_available(available_memory_kib())
}

fn bulk_cache_size_kib_for_available(available_kib: Option<u64>) -> u64 {
    available_kib
        .map(|available| available / BULK_CACHE_AVAILABLE_MEMORY_DIVISOR)
        .unwrap_or(BULK_CACHE_FALLBACK_KIB)
        .clamp(BULK_CACHE_MIN_KIB, BULK_CACHE_MAX_KIB)
}

async fn configure_bulk_memory(connection: &mut SqliteConnection) -> Result<(), sqlx::Error> {
    let cache_kib = bulk_cache_size_kib();
    qanvuli_utils::logging::stderr(format_args!(
        "bulk load: SQLite page cache limited to {cache_kib} KiB"
    ));
    let pragma = format!("PRAGMA cache_size=-{cache_kib}");
    // `cache_kib` is an internally computed, bounded integer rather than user input.
    sqlx::query(sqlx::AssertSqlSafe(pragma.as_str()))
        .execute(connection)
        .await?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn available_memory_kib() -> Option<u64> {
    let host_available = std::fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|contents| parse_mem_available_kib(&contents));
    match (host_available, cgroup_v2_available_kib()) {
        (Some(host), Some(cgroup)) => Some(host.min(cgroup)),
        (host, cgroup) => host.or(cgroup),
    }
}

#[cfg(not(target_os = "linux"))]
fn available_memory_kib() -> Option<u64> {
    None
}

#[cfg(target_os = "linux")]
fn parse_mem_available_kib(contents: &str) -> Option<u64> {
    contents.lines().find_map(|line| {
        let value = line.strip_prefix("MemAvailable:")?;
        value.split_whitespace().next()?.parse().ok()
    })
}

#[cfg(target_os = "linux")]
fn cgroup_v2_available_kib() -> Option<u64> {
    let cgroup_membership = std::fs::read_to_string("/proc/self/cgroup").ok()?;
    let cgroup_path = cgroup_membership
        .lines()
        .find_map(|line| line.strip_prefix("0::"))?;
    let root = Path::new("/sys/fs/cgroup");
    let mut directory = root.join(cgroup_path.trim_start_matches('/'));
    let mut available_bytes: Option<u64> = None;
    loop {
        let limit = read_u64_file(&directory.join("memory.max"));
        let current = read_u64_file(&directory.join("memory.current"));
        if let (Some(limit), Some(current)) = (limit, current) {
            let headroom = limit.saturating_sub(current);
            available_bytes = Some(available_bytes.map_or(headroom, |value| value.min(headroom)));
        }
        if directory == root || !directory.pop() || !directory.starts_with(root) {
            break;
        }
    }
    available_bytes.map(|bytes| bytes / 1024)
}

#[cfg(target_os = "linux")]
fn read_u64_file(path: &Path) -> Option<u64> {
    std::fs::read_to_string(path).ok()?.trim().parse().ok()
}

async fn run_timed_stage(
    connection: &mut SqliteConnection,
    label: &str,
    sql: &'static str,
) -> Result<(), sqlx::Error> {
    qanvuli_utils::logging::stderr(format_args!("cve maintenance: {label} started"));
    let started = Instant::now();
    match sqlx::raw_sql(sql).execute(&mut *connection).await {
        Ok(_) => {
            qanvuli_utils::logging::stderr(format_args!(
                "cve maintenance: {label} completed in {:?}",
                started.elapsed()
            ));
            Ok(())
        }
        Err(error) => {
            qanvuli_utils::logging::stderr(format_args!(
                "cve maintenance: {label} failed after {:?}: {error}",
                started.elapsed()
            ));
            Err(error)
        }
    }
}

/// Configures SQLite for bulk loading.
pub(crate) async fn prepare_cve_bulk_load(
    connection: &mut SqliteConnection,
) -> Result<(), sqlx::Error> {
    // Index and search-projection rebuilds materialize large sort/grouping B-trees. Keeping
    // those in memory can exceed a small host's memory limit after the full CVE archive has
    // been loaded. Use disk-backed temporary storage and a bounded page cache.
    sqlx::raw_sql(
        r#"
        PRAGMA foreign_keys=OFF;
        PRAGMA journal_mode=MEMORY;
        PRAGMA synchronous=OFF;
        PRAGMA temp_store=FILE;
        PRAGMA locking_mode=EXCLUSIVE;
        DROP INDEX IF EXISTS idx_read_json_file_filename;
        DROP INDEX IF EXISTS idx_cve_published_at_cve_id;
        DROP INDEX IF EXISTS idx_cve_updated_at_cve_id;
        DROP INDEX IF EXISTS idx_cve_cvss_cve_db_id;
        DROP INDEX IF EXISTS idx_cve_cvss_severity_score;
        DROP INDEX IF EXISTS idx_cve_affected_cve_db_id;
        DROP INDEX IF EXISTS idx_cve_affected_vendor_product_cve_db_id;
        DROP INDEX IF EXISTS idx_cve_affected_names;
        DROP INDEX IF EXISTS idx_cve_cvss_scores;
        DROP INDEX IF EXISTS idx_cve_rejected;
        DROP INDEX IF EXISTS idx_cve_cwe_cwe_id_cve_db_id;
        "#,
    )
    .execute(&mut *connection)
    .await?;
    configure_bulk_memory(connection).await?;
    Ok(())
}

/// Recreates deferred indexes and restores normal SQLite durability after a full import.
pub(crate) async fn finish_cve_bulk_load(
    connection: &mut SqliteConnection,
) -> Result<(), sqlx::Error> {
    finish_cve_bulk_load_with_index_signal(connection, None).await
}

pub(crate) async fn finish_cve_bulk_load_with_index_signal(
    connection: &mut SqliteConnection,
    index_started: Option<tokio::sync::oneshot::Sender<()>>,
) -> Result<(), sqlx::Error> {
    if let Some(index_started) = index_started {
        let _ = index_started.send(());
    }
    for (label, sql) in [
        (
            "source-file index",
            "CREATE INDEX IF NOT EXISTS idx_read_json_file_filename ON read_json_file(filename)",
        ),
        (
            "CVE published ordering index",
            "CREATE INDEX IF NOT EXISTS idx_cve_published_at_cve_id ON cve(published_at, cve_id)",
        ),
        (
            "CVE updated ordering index",
            "CREATE INDEX IF NOT EXISTS idx_cve_updated_at_cve_id ON cve(updated_at, cve_id)",
        ),
        (
            "CVSS CVE lookup index",
            "CREATE INDEX IF NOT EXISTS idx_cve_cvss_cve_db_id ON cve_cvss(cve_db_id)",
        ),
        (
            "CVSS severity index",
            "CREATE INDEX IF NOT EXISTS idx_cve_cvss_severity_score ON cve_cvss(base_severity, base_score)",
        ),
        (
            "affected CVE lookup index",
            "CREATE INDEX IF NOT EXISTS idx_cve_affected_cve_db_id ON cve_affected(cve_db_id)",
        ),
        (
            "affected package lookup index",
            "CREATE INDEX IF NOT EXISTS idx_cve_affected_vendor_product_cve_db_id ON cve_affected(vendor, product, cve_db_id)",
        ),
        (
            "CWE lookup index",
            "CREATE INDEX IF NOT EXISTS idx_cve_cwe_cwe_id_cve_db_id ON cve_cwe(cwe_id, cve_db_id)",
        ),
    ] {
        run_timed_stage(connection, label, sql).await?;
    }
    ensure_search_indexes(connection).await?;
    rebuild_cve_search(connection).await?;
    for (label, sql) in [
        (
            "planner statistics",
            // 0x10000 examines every table on a newly built connection; 0x00002 runs
            // ANALYZE only where SQLite determines that fresh statistics are useful.
            "PRAGMA optimize=0x10002",
        ),
        (
            "durability restore",
            "PRAGMA foreign_keys=ON; PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA locking_mode=NORMAL; PRAGMA temp_store=DEFAULT; PRAGMA cache_size=-2000; PRAGMA wal_checkpoint(TRUNCATE)",
        ),
    ] {
        run_timed_stage(connection, label, sql).await?;
    }
    Ok(())
}

pub(crate) async fn prepare_osv_bulk_load(
    connection: &mut SqliteConnection,
) -> Result<(), sqlx::Error> {
    // OSV index creation has the same peak-memory characteristics as the CVE rebuild above.
    sqlx::raw_sql(
        r#"
        PRAGMA foreign_keys=OFF;
        PRAGMA journal_mode=MEMORY;
        PRAGMA synchronous=OFF;
        PRAGMA temp_store=FILE;
        PRAGMA locking_mode=EXCLUSIVE;
        DROP INDEX IF EXISTS idx_osv_raw_records_content_hash;
        DROP INDEX IF EXISTS idx_osv_aliases_alias;
        DROP INDEX IF EXISTS idx_osv_cve_search_cve_id;
        DROP INDEX IF EXISTS idx_osv_affected_packages_lookup;
        DROP INDEX IF EXISTS idx_osv_package_identity;
        DROP INDEX IF EXISTS idx_osv_package_purl;
        DROP INDEX IF EXISTS idx_osv_affected_packages_osv_id;
        DROP INDEX IF EXISTS idx_osv_published_asc;
        DROP INDEX IF EXISTS idx_osv_published_desc;
        DROP INDEX IF EXISTS idx_osv_modified_osv_id;
        DROP INDEX IF EXISTS idx_osv_ranges_package;
        DROP INDEX IF EXISTS idx_osv_range_events_range;
        DROP INDEX IF EXISTS idx_identifier_edges_to;
        DROP INDEX IF EXISTS idx_identifier_edges_from;
        "#,
    )
    .execute(&mut *connection)
    .await?;
    configure_bulk_memory(connection).await?;
    Ok(())
}

pub(crate) async fn finish_osv_bulk_load(
    connection: &mut SqliteConnection,
) -> Result<(), sqlx::Error> {
    // SQLite may retain locks through cached prepared statements after hundreds of thousands of
    // inserts. Finalize them before schema DDL and journal-mode transitions.
    connection
        .clear_cached_statements()
        .await
        .map_err(|error| {
            sqlx::Error::Protocol(format!(
                "failed to clear OSV bulk-load statement cache: {error}"
            ))
        })?;
    super::schema::create_package_identity_indexes(connection).await?;
    sqlx::raw_sql(r#"
        CREATE INDEX IF NOT EXISTS idx_osv_raw_records_content_hash ON osv_raw_records(content_hash);
        CREATE INDEX IF NOT EXISTS idx_osv_aliases_alias ON osv_aliases(alias_id);
        CREATE INDEX IF NOT EXISTS idx_osv_cve_search_cve_id ON osv_cve_search(cve_id);
        CREATE INDEX IF NOT EXISTS idx_osv_affected_packages_lookup ON osv_affected_packages(ecosystem COLLATE NOCASE, package_name COLLATE NOCASE);
        CREATE INDEX IF NOT EXISTS idx_osv_affected_packages_osv_id ON osv_affected_packages(osv_id);
        CREATE INDEX IF NOT EXISTS idx_osv_published_asc ON osv_advisories(published_at IS NULL, published_at ASC, osv_id ASC);
        CREATE INDEX IF NOT EXISTS idx_osv_published_desc ON osv_advisories(published_at IS NULL, published_at DESC, osv_id DESC);
        CREATE INDEX IF NOT EXISTS idx_osv_modified_osv_id ON osv_advisories(modified_at, osv_id);
        CREATE INDEX IF NOT EXISTS idx_osv_ranges_package ON osv_ranges(affected_package_id);
        CREATE INDEX IF NOT EXISTS idx_osv_range_events_range ON osv_range_events(range_id, event_order);
        CREATE INDEX IF NOT EXISTS idx_identifier_edges_to ON vulnerability_identifier_edges(to_identifier);
        CREATE INDEX IF NOT EXISTS idx_identifier_edges_from ON vulnerability_identifier_edges(from_identifier);
    "#)
    .execute(&mut *connection)
    .await
    .map_err(|error| {
        sqlx::Error::Protocol(format!("failed to rebuild OSV indexes: {error}"))
    })?;
    rebuild_osv_search(connection).await.map_err(|error| {
        sqlx::Error::Protocol(format!("failed to rebuild OSV search data: {error}"))
    })?;
    connection
        .clear_cached_statements()
        .await
        .map_err(|error| {
            sqlx::Error::Protocol(format!(
                "failed to clear OSV maintenance statement cache: {error}"
            ))
        })?;
    sqlx::query("PRAGMA foreign_keys=ON")
        .execute(&mut *connection)
        .await
        .map_err(|error| {
            sqlx::Error::Protocol(format!("failed to restore OSV foreign keys: {error}"))
        })?;
    sqlx::query("PRAGMA locking_mode=NORMAL")
        .execute(&mut *connection)
        .await
        .map_err(|error| {
            sqlx::Error::Protocol(format!("failed to restore OSV locking mode: {error}"))
        })?;
    let database_path: String = sqlx::query("PRAGMA database_list")
        .fetch_one(&mut *connection)
        .await
        .map_err(|error| {
            sqlx::Error::Protocol(format!("failed to inspect OSV database path: {error}"))
        })?
        .try_get("file")?;
    let journal_mode: String = sqlx::query_scalar("PRAGMA journal_mode=WAL")
        .fetch_one(&mut *connection)
        .await
        .map_err(|error| {
            sqlx::Error::Protocol(format!("failed to restore OSV WAL mode: {error}"))
        })?;
    let in_memory = database_path.is_empty() || database_path.eq_ignore_ascii_case(":memory:");
    if !journal_mode.eq_ignore_ascii_case("wal")
        && !(in_memory && journal_mode.eq_ignore_ascii_case("memory"))
    {
        return Err(sqlx::Error::Protocol(format!(
            "failed to restore OSV WAL mode: SQLite selected {journal_mode}"
        )));
    }
    sqlx::query("PRAGMA synchronous=NORMAL")
        .execute(&mut *connection)
        .await
        .map_err(|error| {
            sqlx::Error::Protocol(format!("failed to restore OSV synchronous mode: {error}"))
        })?;
    sqlx::raw_sql("PRAGMA temp_store=DEFAULT; PRAGMA cache_size=-2000;")
        .execute(&mut *connection)
        .await
        .map_err(|error| {
            sqlx::Error::Protocol(format!(
                "failed to restore OSV temporary-storage settings: {error}"
            ))
        })?;
    Ok(())
}

/// Creates the optional search indexes that a database built by an earlier version lacks.
pub(crate) async fn ensure_search_indexes(
    connection: &mut SqliteConnection,
) -> Result<(), sqlx::Error> {
    for (label, sql) in super::schema::OPTIONAL_SEARCH_INDEXES {
        run_timed_stage(connection, label, sql).await?;
    }
    Ok(())
}

/// Rebuilds every SQLx-owned external-content FTS5 index on one writer connection.
pub(crate) async fn rebuild_search(connection: &mut SqliteConnection) -> Result<(), sqlx::Error> {
    ensure_search_indexes(connection).await?;
    rebuild_cve_search(connection).await?;
    rebuild_osv_search(connection).await
}

/// Rebuilds only the OSV FTS projection after a deferred OSV ZIP import.
pub(crate) async fn rebuild_osv_search(
    connection: &mut SqliteConnection,
) -> Result<(), sqlx::Error> {
    let mut transaction = connection.begin().await?;
    sqlx::raw_sql(
        "DELETE FROM osv_text_fts; INSERT INTO osv_text_fts(rowid, osv_id, summary, details, aliases, packages) SELECT advisory.rowid, advisory.osv_id, COALESCE(advisory.summary, ''), COALESCE(advisory.details, ''), COALESCE((SELECT group_concat(alias_id, ' ') FROM osv_aliases WHERE osv_aliases.osv_id=advisory.osv_id), ''), COALESCE((SELECT group_concat(COALESCE(ecosystem, '') || ' ' || COALESCE(package_name, '') || ' ' || COALESCE(purl, ''), ' ') FROM osv_affected_packages WHERE osv_affected_packages.osv_id=advisory.osv_id), '') FROM osv_advisories advisory;",
    )
    .execute(&mut *transaction)
    .await?;
    transaction.commit().await
}

/// Rebuilds CVE FTS after a bulk load with disabled triggers.
pub(crate) async fn rebuild_cve_search(
    connection: &mut SqliteConnection,
) -> Result<(), sqlx::Error> {
    run_timed_stage(
        connection,
        "clear CVE summary projection",
        "DELETE FROM cve_summary_index",
    )
    .await?;
    run_timed_stage(
        connection,
        "build CVE summary projection",
        r#"
        INSERT INTO cve_summary_index(cve_db_id, cve_id, title, description_en, affected_text, vendor_text, product_text, reference_text)
        WITH
        affected_agg AS (
            SELECT cve_db_id,
                   group_concat(COALESCE(vendor, '') || ' ' || COALESCE(product, '') || ' ' || COALESCE(package_name, '') || ' ' || version_text, ' ') AS affected_text,
                   group_concat(COALESCE(vendor, ''), ' ') AS vendor_text,
                   group_concat(COALESCE(product, '') || ' ' || COALESCE(package_name, ''), ' ') AS product_text
            FROM cve_affected GROUP BY cve_db_id
        )
        SELECT c.id, c.cve_id, c.title, c.description_en,
               COALESCE(affected.affected_text, ''), COALESCE(affected.vendor_text, ''),
               COALESCE(affected.product_text, ''), c.reference_text
        FROM cve c
        LEFT JOIN affected_agg affected ON affected.cve_db_id=c.id
        "#,
    )
    .await?;
    run_timed_stage(
        connection,
        "clear CVE summary FTS",
        "DELETE FROM cve_summary_fts",
    )
    .await?;
    run_timed_stage(
        connection,
        "build CVE summary FTS",
        r#"
        INSERT INTO cve_summary_fts(rowid, cve_id, title, description_en, affected_text, reference_text)
        SELECT cve_db_id, cve_id, title, COALESCE(description_en, ''), affected_text, reference_text FROM cve_summary_index
        "#,
    )
    .await?;
    run_timed_stage(
        connection,
        "clear affected FTS",
        "DELETE FROM cve_affected_summary_fts",
    )
    .await?;
    run_timed_stage(
        connection,
        "build affected FTS",
        r#"
        INSERT INTO cve_affected_summary_fts(rowid, cve_id, vendor_text, product_text, affected_text)
        SELECT cve_db_id, cve_id, vendor_text, product_text, affected_text FROM cve_summary_index
        "#,
    )
    .await?;
    Ok(())
}

/// CVEs refreshed per transaction. Bounds the WAL when an update applies a full archive.
const CVE_SEARCH_REFRESH_BATCH_SIZE: usize = 10_000;

/// Refreshes the derived CVE projections for a delta's changed CVE IDs.
///
/// Delta imports already normalize only these parent rows. Rebuilding all search tables here
/// would turn a small update into a full-table delete and FTS reindex. Each batch commits the
/// projection and both FTS tables together, so an interruption cannot leave a CVE unsearchable.
pub(crate) async fn refresh_cve_search_for_ids(
    connection: &mut SqliteConnection,
    cve_ids: impl IntoIterator<Item = String>,
) -> Result<(), sqlx::Error> {
    let cve_ids = cve_ids.into_iter().collect::<BTreeSet<_>>();
    if cve_ids.is_empty() {
        return Ok(());
    }
    let cve_ids = cve_ids.into_iter().collect::<Vec<_>>();
    sqlx::query(
        "CREATE TEMP TABLE IF NOT EXISTS cve_search_refresh( \
            cve_db_id INTEGER PRIMARY KEY, cve_id TEXT, title TEXT, description_en TEXT, \
            affected_text TEXT, vendor_text TEXT, product_text TEXT, reference_text TEXT, \
            summary_changed INTEGER, affected_changed INTEGER)",
    )
    .execute(&mut *connection)
    .await?;
    for ids in cve_ids.chunks(CVE_SEARCH_REFRESH_BATCH_SIZE) {
        refresh_cve_search_batch(connection, ids).await?;
    }
    sqlx::query("DROP TABLE temp.cve_search_refresh")
        .execute(&mut *connection)
        .await?;
    Ok(())
}

async fn refresh_cve_search_batch(
    connection: &mut SqliteConnection,
    cve_ids: &[String],
) -> Result<(), sqlx::Error> {
    let cve_ids = serde_json::to_string(cve_ids)
        .map_err(|error| sqlx::Error::Protocol(format!("failed to encode CVE IDs: {error}")))?;
    let mut transaction = connection.begin().await?;
    sqlx::query("DELETE FROM temp.cve_search_refresh")
        .execute(&mut *transaction)
        .await?;
    // Many CVE updates leave the searchable text alone, and FTS maintenance dominates a refresh,
    // so compare first. The docsize lookups also repair rows missing from an FTS table.
    sqlx::query(
        r#"
        INSERT INTO temp.cve_search_refresh
        WITH
        target AS (
            SELECT id, cve_id, title, description_en, reference_text FROM cve
            WHERE cve_id IN (SELECT value FROM json_each(?))
        ),
        affected_agg AS (
            SELECT affected.cve_db_id,
                   group_concat(COALESCE(affected.vendor, '') || ' ' || COALESCE(affected.product, '') || ' ' || COALESCE(affected.package_name, '') || ' ' || affected.version_text, ' ') AS affected_text,
                   group_concat(COALESCE(affected.vendor, ''), ' ') AS vendor_text,
                   group_concat(COALESCE(affected.product, '') || ' ' || COALESCE(affected.package_name, ''), ' ') AS product_text
            FROM cve_affected affected JOIN target ON target.id=affected.cve_db_id
            GROUP BY affected.cve_db_id
        ),
        current AS (
            SELECT target.id, target.cve_id, target.title, target.description_en,
                   COALESCE(affected.affected_text, '') AS affected_text,
                   COALESCE(affected.vendor_text, '') AS vendor_text,
                   COALESCE(affected.product_text, '') AS product_text,
                   target.reference_text
            FROM target LEFT JOIN affected_agg affected ON affected.cve_db_id=target.id
        )
        SELECT current.*,
               stored.cve_db_id IS NULL
                   OR current.title IS NOT stored.title
                   OR current.description_en IS NOT stored.description_en
                   OR current.affected_text IS NOT stored.affected_text
                   OR current.reference_text IS NOT stored.reference_text
                   OR NOT EXISTS (SELECT 1 FROM cve_summary_fts_docsize WHERE id=current.id),
               stored.cve_db_id IS NULL
                   OR current.affected_text IS NOT stored.affected_text
                   OR current.vendor_text IS NOT stored.vendor_text
                   OR current.product_text IS NOT stored.product_text
                   OR NOT EXISTS (SELECT 1 FROM cve_affected_summary_fts_docsize WHERE id=current.id)
        FROM current LEFT JOIN cve_summary_index stored ON stored.cve_db_id=current.id
        "#,
    )
    .bind(cve_ids)
    .execute(&mut *transaction)
    .await?;
    // FTS5 flushes its pending terms whenever rowids go backwards, so write in rowid order.
    for sql in [
        "INSERT OR REPLACE INTO cve_summary_index(cve_db_id, cve_id, title, description_en, affected_text, vendor_text, product_text, reference_text) \
         SELECT cve_db_id, cve_id, title, description_en, affected_text, vendor_text, product_text, reference_text \
         FROM temp.cve_search_refresh WHERE summary_changed OR affected_changed ORDER BY cve_db_id",
        "INSERT OR REPLACE INTO cve_summary_fts(rowid, cve_id, title, description_en, affected_text, reference_text) \
         SELECT cve_db_id, cve_id, title, description_en, affected_text, reference_text \
         FROM temp.cve_search_refresh WHERE summary_changed ORDER BY cve_db_id",
        "INSERT OR REPLACE INTO cve_affected_summary_fts(rowid, cve_id, vendor_text, product_text, affected_text) \
         SELECT cve_db_id, cve_id, vendor_text, product_text, affected_text \
         FROM temp.cve_search_refresh WHERE affected_changed ORDER BY cve_db_id",
    ] {
        sqlx::query(sql).execute(&mut *transaction).await?;
    }
    transaction.commit().await
}

/// Verifies the schema objects required by queries.
pub(crate) async fn check_required_schema(
    connection: &mut SqliteConnection,
) -> Result<(), sqlx::Error> {
    for name in [
        "schema_meta",
        "app_metadata",
        "cve",
        "cwe",
        "cve_cvss",
        "cve_affected",
        "cve_cwe",
        "capec",
        "capec_parent",
        "capec_cwe",
        "capec_category",
        "capec_category_member",
        "capec_view",
        "capec_view_category",
        "capec_view_capec",
        "capec_external_reference",
        "capec_external_reference_author",
        "capec_reference",
        "capec_category_reference",
        "capec_view_reference",
        "capec_category_history",
        "capec_view_history",
        "capec_category_note",
        "capec_view_note",
        "capec_category_taxonomy_mapping",
        "read_json_file",
        "cve_zip_file",
        "db_sources",
        "source_sync_state",
        "osv_raw_records",
        "osv_advisories",
        "osv_aliases",
        "osv_cve_search",
        "osv_token_cve_search",
        "osv_affected_packages",
        "osv_ranges",
        "osv_range_events",
        "osv_versions",
        "osv_references",
        "kev_raw_records",
        "kev_entries",
        "epss_raw_records",
        "epss_current",
        "ssvc_assessments",
        "vulnerability_identifiers",
        "vulnerability_identifier_edges",
        "identifier_components",
        "cve_summary_index",
        "cve_summary_fts",
        "cve_affected_summary_fts",
        "osv_text_fts",
        "idx_read_json_file_filename",
        "idx_cve_published_at_cve_id",
        "idx_cve_updated_at_cve_id",
        "idx_cve_cvss_cve_db_id",
        "idx_cve_affected_cve_db_id",
        "idx_cve_cwe_cwe_id_cve_db_id",
        "idx_capec_status_type",
        "idx_capec_parent_parent",
        "idx_capec_cwe_cwe",
        "idx_capec_category_member_capec",
        "idx_capec_view_capec_capec",
        "idx_capec_view_category_category",
        "idx_osv_affected_packages_lookup",
        "idx_osv_package_identity",
        "idx_osv_package_purl",
        "idx_osv_aliases_alias",
        "idx_osv_ranges_package",
        "idx_osv_range_events_range",
        "idx_identifier_edges_to",
        "idx_identifier_edges_from",
        "idx_ssvc_decision_points",
    ] {
        let found: Option<String> =
            sqlx::query_scalar("SELECT name FROM sqlite_master WHERE name = ? LIMIT 1")
                .bind(name)
                .fetch_optional(&mut *connection)
                .await?;
        if found.is_none() {
            return Err(sqlx::Error::Protocol(format!(
                "required schema object is missing: {name}; database rebuild required"
            )));
        }
    }
    let schema_version: Option<i64> = sqlx::query_scalar("SELECT version FROM schema_meta LIMIT 1")
        .fetch_optional(&mut *connection)
        .await?;
    if schema_version != Some(super::schema::SCHEMA_VERSION) {
        return Err(sqlx::Error::Protocol(format!(
            "unsupported schema version {schema_version:?}; database rebuild required"
        )));
    }
    for (table, columns, pragma) in [
        (
            "cve",
            &[
                "id",
                "cve_id",
                "state",
                "published_at",
                "updated_at",
                "serial",
                "title",
                "description_en",
                "reference_text",
                "raw_json",
            ][..],
            "SELECT name FROM pragma_table_info('cve')",
        ),
        (
            "cve_cvss",
            &[
                "id",
                "cve_db_id",
                "version",
                "base_score",
                "base_severity",
                "vector_string",
                "source",
                "raw_json",
            ][..],
            "SELECT name FROM pragma_table_info('cve_cvss')",
        ),
        (
            "cve_affected",
            &[
                "id",
                "cve_db_id",
                "vendor",
                "product",
                "package_name",
                "collection_url",
                "default_status",
                "version_text",
                "raw_json",
            ][..],
            "SELECT name FROM pragma_table_info('cve_affected')",
        ),
        (
            "cve_cwe",
            &["cve_db_id", "cwe_id"][..],
            "SELECT name FROM pragma_table_info('cve_cwe')",
        ),
        (
            "capec",
            &[
                "id",
                "name",
                "description",
                "extended_description",
                "status",
                "abstraction",
            ][..],
            "SELECT name FROM pragma_table_info('capec')",
        ),
        (
            "capec_parent",
            &["capec_id", "parent_id", "relation_order"][..],
            "SELECT name FROM pragma_table_info('capec_parent')",
        ),
        (
            "capec_cwe",
            &["capec_id", "cwe_id", "relation_order"][..],
            "SELECT name FROM pragma_table_info('capec_cwe')",
        ),
        (
            "cve_summary_index",
            &[
                "cve_db_id",
                "cve_id",
                "title",
                "description_en",
                "affected_text",
                "vendor_text",
                "product_text",
                "reference_text",
            ][..],
            "SELECT name FROM pragma_table_info('cve_summary_index')",
        ),
        (
            "osv_raw_records",
            &[
                "id",
                "osv_id",
                "source_path",
                "provider_published_at",
                "provider_modified_at",
                "fetched_at",
                "content_hash",
                "raw_json",
            ][..],
            "SELECT name FROM pragma_table_info('osv_raw_records')",
        ),
        (
            "osv_advisories",
            &[
                "osv_id",
                "schema_version",
                "published_at",
                "modified_at",
                "withdrawn_at",
                "summary",
                "details",
                "raw_record_id",
            ][..],
            "SELECT name FROM pragma_table_info('osv_advisories')",
        ),
        (
            "osv_aliases",
            &["osv_id", "alias_id"][..],
            "SELECT name FROM pragma_table_info('osv_aliases')",
        ),
        (
            "osv_affected_packages",
            &[
                "id",
                "osv_id",
                "affected_order",
                "ecosystem",
                "package_name",
                "purl",
            ][..],
            "SELECT name FROM pragma_table_info('osv_affected_packages')",
        ),
        (
            "osv_ranges",
            &[
                "id",
                "affected_package_id",
                "affected_order",
                "range_order",
                "range_type",
            ][..],
            "SELECT name FROM pragma_table_info('osv_ranges')",
        ),
        (
            "osv_range_events",
            &["id", "range_id", "event_type", "value", "event_order"][..],
            "SELECT name FROM pragma_table_info('osv_range_events')",
        ),
        (
            "osv_versions",
            &["affected_package_id", "version"][..],
            "SELECT name FROM pragma_table_info('osv_versions')",
        ),
        (
            "source_sync_state",
            &[
                "source",
                "last_attempt_at",
                "last_success_at",
                "status",
                "error_message",
                "last_cursor",
                "content_hash",
                "schema_version",
                "record_count",
            ][..],
            "SELECT name FROM pragma_table_info('source_sync_state')",
        ),
        (
            "kev_entries",
            &[
                "cve_id",
                "vendor_project",
                "product",
                "vulnerability_name",
                "date_added",
                "short_description",
                "required_action",
                "due_date",
                "known_ransomware_campaign_use",
                "notes",
                "fetched_at",
                "raw_record_id",
            ][..],
            "SELECT name FROM pragma_table_info('kev_entries')",
        ),
        (
            "epss_current",
            &[
                "cve_id",
                "epss",
                "percentile",
                "score_date",
                "model_version",
                "fetched_at",
                "raw_record_id",
            ][..],
            "SELECT name FROM pragma_table_info('epss_current')",
        ),
        (
            "ssvc_assessments",
            &[
                "cve_id",
                "provider",
                "role",
                "version",
                "assessed_at",
                "exploitation",
                "automatable",
                "technical_impact",
                "fetched_at",
                "raw_json",
            ][..],
            "SELECT name FROM pragma_table_info('ssvc_assessments')",
        ),
    ] {
        let actual: Vec<String> = sqlx::query_scalar(pragma)
            .fetch_all(&mut *connection)
            .await?;
        for column in columns {
            if !actual.iter().any(|actual| actual == column) {
                return Err(sqlx::Error::Protocol(format!(
                    "required column is missing: {table}.{column}; database rebuild required"
                )));
            }
        }
    }
    for fts_table in [
        "cve_summary_fts",
        "cve_affected_summary_fts",
        "osv_text_fts",
    ] {
        let definition: Option<String> =
            sqlx::query_scalar("SELECT sql FROM sqlite_master WHERE name=? AND type='table'")
                .bind(fts_table)
                .fetch_optional(&mut *connection)
                .await?;
        if !definition.is_some_and(|sql| sql.to_ascii_lowercase().contains("using fts5")) {
            return Err(sqlx::Error::Protocol(format!(
                "required FTS5 virtual table is invalid: {fts_table}; database rebuild required"
            )));
        }
    }
    for (index, expected_columns) in [
        ("idx_cve_cvss_cve_db_id", &["cve_db_id"][..]),
        ("idx_cve_affected_cve_db_id", &["cve_db_id"][..]),
        ("idx_cve_cwe_cwe_id_cve_db_id", &["cwe_id", "cve_db_id"][..]),
        (
            "idx_osv_affected_packages_lookup",
            &["ecosystem", "package_name"][..],
        ),
        ("idx_osv_aliases_alias", &["alias_id"][..]),
        ("idx_osv_ranges_package", &["affected_package_id"][..]),
        (
            "idx_osv_range_events_range",
            &["range_id", "event_order"][..],
        ),
        (
            "idx_ssvc_decision_points",
            &["exploitation", "automatable", "technical_impact", "cve_id"][..],
        ),
    ] {
        let actual: Vec<String> =
            sqlx::query_scalar("SELECT name FROM pragma_index_info(?) ORDER BY seqno")
                .bind(index)
                .fetch_all(&mut *connection)
                .await?;
        if actual.iter().map(String::as_str).collect::<Vec<_>>() != expected_columns {
            return Err(sqlx::Error::Protocol(format!(
                "required index has wrong columns: {index}; database rebuild required"
            )));
        }
    }
    for (table, columns) in [
        ("osv_raw_records", &["osv_id"][..]),
        ("osv_aliases", &["osv_id", "alias_id"][..]),
        ("osv_versions", &["affected_package_id", "version"][..]),
    ] {
        let index_names: Vec<String> =
            sqlx::query_scalar("SELECT name FROM pragma_index_list(?) WHERE \"unique\"=1")
                .bind(table)
                .fetch_all(&mut *connection)
                .await?;
        let mut found = false;
        for index in index_names {
            let actual: Vec<String> =
                sqlx::query_scalar("SELECT name FROM pragma_index_info(?) ORDER BY seqno")
                    .bind(index)
                    .fetch_all(&mut *connection)
                    .await?;
            if actual.iter().map(String::as_str).collect::<Vec<_>>() == columns {
                found = true;
                break;
            }
        }
        if !found {
            return Err(sqlx::Error::Protocol(format!(
                "required UNIQUE constraint is missing: {table}({}); database rebuild required",
                columns.join(", ")
            )));
        }
    }
    for (table, from_column, target_table, target_column) in [
        ("cve_cvss", "cve_db_id", "cve", "id"),
        ("cve_affected", "cve_db_id", "cve", "id"),
        ("osv_advisories", "raw_record_id", "osv_raw_records", "id"),
        ("osv_aliases", "osv_id", "osv_advisories", "osv_id"),
        (
            "osv_affected_packages",
            "osv_id",
            "osv_advisories",
            "osv_id",
        ),
        (
            "osv_ranges",
            "affected_package_id",
            "osv_affected_packages",
            "id",
        ),
        ("osv_range_events", "range_id", "osv_ranges", "id"),
        (
            "osv_versions",
            "affected_package_id",
            "osv_affected_packages",
            "id",
        ),
        ("kev_entries", "raw_record_id", "kev_raw_records", "id"),
        ("epss_current", "raw_record_id", "epss_raw_records", "id"),
        ("ssvc_assessments", "cve_id", "cve", "cve_id"),
    ] {
        let rows = sqlx::query("SELECT * FROM pragma_foreign_key_list(?)")
            .bind(table)
            .fetch_all(&mut *connection)
            .await?;
        let found = rows.iter().any(|row| {
            row.try_get::<String, _>("from").ok().as_deref() == Some(from_column)
                && row.try_get::<String, _>("table").ok().as_deref() == Some(target_table)
                && row.try_get::<String, _>("to").ok().as_deref() == Some(target_column)
        });
        if !found {
            return Err(sqlx::Error::Protocol(format!(
                "required foreign key is missing: {table}.{from_column} -> {target_table}.{target_column}; database rebuild required"
            )));
        }
    }
    check_foreign_keys_enabled(connection).await
}

pub(crate) async fn check_foreign_keys_enabled(
    connection: &mut SqliteConnection,
) -> Result<(), sqlx::Error> {
    let foreign_keys: i64 = sqlx::query_scalar("PRAGMA foreign_keys")
        .fetch_one(&mut *connection)
        .await?;
    if foreign_keys != 1 {
        return Err(sqlx::Error::Protocol(
            "SQLite foreign key enforcement is disabled on this connection".to_owned(),
        ));
    }
    Ok(())
}

pub(crate) async fn check_sqlite_quick(
    connection: &mut SqliteConnection,
) -> Result<(), sqlx::Error> {
    check_foreign_keys_enabled(connection).await?;
    let result: String = sqlx::query_scalar("PRAGMA quick_check(1)")
        .fetch_one(&mut *connection)
        .await?;
    if result != "ok" {
        return Err(sqlx::Error::Protocol(format!(
            "SQLite quick_check failed: {result}"
        )));
    }
    Ok(())
}

pub(crate) async fn check_sqlite_integrity(
    connection: &mut SqliteConnection,
) -> Result<(), sqlx::Error> {
    let result: String = sqlx::query_scalar("PRAGMA integrity_check")
        .fetch_one(&mut *connection)
        .await?;
    if result != "ok" {
        return Err(sqlx::Error::Protocol(format!(
            "SQLite integrity_check failed: {result}"
        )));
    }
    Ok(())
}

pub(crate) async fn check_foreign_key_integrity(
    connection: &mut SqliteConnection,
) -> Result<(), sqlx::Error> {
    let violation = sqlx::query("PRAGMA foreign_key_check")
        .fetch_optional(&mut *connection)
        .await?;
    if violation.is_some() {
        return Err(sqlx::Error::Protocol(
            "SQLite foreign_key_check found a violation".to_owned(),
        ));
    }
    Ok(())
}

/// Checks an FTS5 index using SQLite's native integrity command.
pub(crate) async fn check_fts5_integrity(
    connection: &mut SqliteConnection,
    table: &str,
) -> Result<(), sqlx::Error> {
    let integrity_sql = match table {
        "cve_summary_fts" => {
            "INSERT INTO cve_summary_fts(cve_summary_fts) VALUES('integrity-check')"
        }
        "cve_affected_summary_fts" => {
            "INSERT INTO cve_affected_summary_fts(cve_affected_summary_fts) VALUES('integrity-check')"
        }
        "osv_text_fts" => "INSERT INTO osv_text_fts(osv_text_fts) VALUES('integrity-check')",
        "cve_search_fts" => {
            "INSERT INTO cve_search_fts(cve_search_fts, rank) VALUES('integrity-check', 1)"
        }
        "osv_search_fts" => {
            "INSERT INTO osv_search_fts(osv_search_fts, rank) VALUES('integrity-check', 1)"
        }
        _ => return Err(sqlx::Error::Protocol("unknown FTS table".to_owned())),
    };
    sqlx::query(integrity_sql).execute(&mut *connection).await?;
    Ok(())
}

async fn require_no_mismatch(
    connection: &mut SqliteConnection,
    label: &str,
    query: &'static str,
) -> Result<(), sqlx::Error> {
    if sqlx::query_scalar::<_, i64>(query)
        .fetch_optional(&mut *connection)
        .await?
        .is_some()
    {
        return Err(sqlx::Error::Protocol(format!(
            "search projection mismatch: {label}"
        )));
    }
    Ok(())
}

/// Performs a fixed number of indexed sentinel checks suitable for routine health checks.
/// The checks avoid scans such as `COUNT`, `OFFSET`, and full anti-joins.
pub(crate) async fn check_search_integrity_quick(
    connection: &mut SqliteConnection,
) -> Result<(), sqlx::Error> {
    for (label, query) in [
        (
            "CVE summary FTS first row",
            "SELECT 1 WHERE (SELECT cve_id FROM cve_summary_index ORDER BY rowid LIMIT 1) IS NOT (SELECT cve_id FROM cve_summary_fts ORDER BY rowid LIMIT 1)",
        ),
        (
            "CVE summary FTS last row",
            "SELECT 1 WHERE (SELECT cve_id FROM cve_summary_index ORDER BY rowid DESC LIMIT 1) IS NOT (SELECT cve_id FROM cve_summary_fts ORDER BY rowid DESC LIMIT 1)",
        ),
        (
            "CVE affected FTS first row",
            "SELECT 1 WHERE (SELECT cve_id FROM cve_summary_index ORDER BY rowid LIMIT 1) IS NOT (SELECT cve_id FROM cve_affected_summary_fts ORDER BY rowid LIMIT 1)",
        ),
        (
            "CVE affected FTS last row",
            "SELECT 1 WHERE (SELECT cve_id FROM cve_summary_index ORDER BY rowid DESC LIMIT 1) IS NOT (SELECT cve_id FROM cve_affected_summary_fts ORDER BY rowid DESC LIMIT 1)",
        ),
        (
            "OSV text FTS first row",
            "SELECT 1 WHERE (SELECT osv_id FROM osv_advisories ORDER BY rowid LIMIT 1) IS NOT (SELECT osv_id FROM osv_text_fts ORDER BY rowid LIMIT 1)",
        ),
        (
            "OSV text FTS last row",
            "SELECT 1 WHERE (SELECT osv_id FROM osv_advisories ORDER BY rowid DESC LIMIT 1) IS NOT (SELECT osv_id FROM osv_text_fts ORDER BY rowid DESC LIMIT 1)",
        ),
    ] {
        if sqlx::query_scalar::<_, i64>(query)
            .fetch_optional(&mut *connection)
            .await?
            .is_some()
        {
            return Err(sqlx::Error::Protocol(format!(
                "search projection mismatch: {label}"
            )));
        }
    }
    Ok(())
}

/// Performs complete correspondence checks and may scan tables.
pub(crate) async fn check_search_integrity_full(
    connection: &mut SqliteConnection,
) -> Result<(), sqlx::Error> {
    for (label, query) in [
        (
            "cve missing summary",
            "SELECT id FROM cve EXCEPT SELECT cve_db_id FROM cve_summary_index LIMIT 1",
        ),
        (
            "extra CVE summary",
            "SELECT cve_db_id FROM cve_summary_index EXCEPT SELECT id FROM cve LIMIT 1",
        ),
    ] {
        require_no_mismatch(connection, label, query).await?;
    }
    Ok(())
}

async fn check_complete_fts_correspondence(
    connection: &mut SqliteConnection,
    label: &str,
    missing_sql: &'static str,
    extra_sql: &'static str,
) -> Result<(), sqlx::Error> {
    require_no_mismatch(connection, &format!("{label} missing row"), missing_sql).await?;
    require_no_mismatch(connection, &format!("{label} extra row"), extra_sql).await
}

pub(crate) async fn check_cve_search_full(
    connection: &mut SqliteConnection,
) -> Result<(), sqlx::Error> {
    check_fts5_integrity(connection, "cve_summary_fts").await?;
    check_fts5_integrity(connection, "cve_affected_summary_fts").await?;
    check_search_integrity_full(connection).await?;
    check_complete_fts_correspondence(
        connection,
        "CVE summary FTS",
        "SELECT cve_id FROM cve_summary_index EXCEPT SELECT cve_id FROM cve_summary_fts LIMIT 1",
        "SELECT cve_id FROM cve_summary_fts EXCEPT SELECT cve_id FROM cve_summary_index LIMIT 1",
    )
    .await?;
    check_complete_fts_correspondence(
        connection,
        "CVE affected FTS",
        "SELECT cve_id FROM cve_summary_index EXCEPT SELECT cve_id FROM cve_affected_summary_fts LIMIT 1",
        "SELECT cve_id FROM cve_affected_summary_fts EXCEPT SELECT cve_id FROM cve_summary_index LIMIT 1",
    )
    .await
}

pub(crate) async fn check_osv_search_full(
    connection: &mut SqliteConnection,
) -> Result<(), sqlx::Error> {
    check_fts5_integrity(connection, "osv_text_fts").await?;
    check_complete_fts_correspondence(
        connection,
        "OSV text FTS",
        "SELECT osv_id FROM osv_advisories EXCEPT SELECT osv_id FROM osv_text_fts LIMIT 1",
        "SELECT osv_id FROM osv_text_fts EXCEPT SELECT osv_id FROM osv_advisories LIMIT 1",
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlx::Connection;

    async fn assert_memory_bounded_bulk_settings(connection: &mut SqliteConnection) {
        let temp_store: i64 = sqlx::query_scalar("PRAGMA temp_store")
            .fetch_one(&mut *connection)
            .await
            .unwrap();
        let cache_size: i64 = sqlx::query_scalar("PRAGMA cache_size")
            .fetch_one(&mut *connection)
            .await
            .unwrap();

        assert_eq!(temp_store, 1, "bulk temporary storage must be file-backed");
        assert!(
            (-(BULK_CACHE_MAX_KIB as i64)..=-(BULK_CACHE_MIN_KIB as i64)).contains(&cache_size),
            "bulk page cache must remain bounded: {cache_size}"
        );
    }

    #[test]
    fn bulk_cache_tracks_available_memory_with_safe_bounds() {
        assert_eq!(bulk_cache_size_kib_for_available(None), 64 * 1024);
        assert_eq!(bulk_cache_size_kib_for_available(Some(32 * 1024)), 8 * 1024);
        assert_eq!(
            bulk_cache_size_kib_for_available(Some(1024 * 1024)),
            64 * 1024
        );
        assert_eq!(
            bulk_cache_size_kib_for_available(Some(16 * 1024 * 1024)),
            256 * 1024
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn parses_linux_available_memory() {
        assert_eq!(
            parse_mem_available_kib("MemTotal: 2000000 kB\nMemAvailable: 750000 kB\n"),
            Some(750_000)
        );
    }

    #[tokio::test]
    async fn cve_bulk_load_uses_memory_bounded_sqlite_settings() {
        let mut connection = SqliteConnection::connect("sqlite::memory:").await.unwrap();
        prepare_cve_bulk_load(&mut connection).await.unwrap();
        assert_memory_bounded_bulk_settings(&mut connection).await;
    }

    #[tokio::test]
    async fn osv_bulk_load_uses_memory_bounded_sqlite_settings() {
        let mut connection = SqliteConnection::connect("sqlite::memory:").await.unwrap();
        prepare_osv_bulk_load(&mut connection).await.unwrap();
        assert_memory_bounded_bulk_settings(&mut connection).await;
    }

    #[tokio::test]
    async fn detects_foreign_key_violations_on_the_same_connection() {
        let mut connection = SqliteConnection::connect("sqlite::memory:").await.unwrap();
        sqlx::query("PRAGMA foreign_keys = ON")
            .execute(&mut connection)
            .await
            .unwrap();
        sqlx::query("CREATE TABLE parent (id INTEGER PRIMARY KEY) STRICT")
            .execute(&mut connection)
            .await
            .unwrap();
        sqlx::query("CREATE TABLE child (parent_id INTEGER NOT NULL REFERENCES parent(id)) STRICT")
            .execute(&mut connection)
            .await
            .unwrap();
        assert!(
            sqlx::query("INSERT INTO child VALUES (1)")
                .execute(&mut connection)
                .await
                .is_err()
        );
        check_sqlite_integrity(&mut connection).await.unwrap();
        sqlx::query(
            "CREATE TABLE search_content (id INTEGER PRIMARY KEY, body TEXT NOT NULL) STRICT",
        )
        .execute(&mut connection)
        .await
        .unwrap();
        sqlx::query(
            "CREATE VIRTUAL TABLE cve_search_fts USING fts5(body, content='search_content', content_rowid='id')",
        )
        .execute(&mut connection)
        .await
        .unwrap();
        sqlx::query("INSERT INTO search_content VALUES (1, 'verified text')")
            .execute(&mut connection)
            .await
            .unwrap();
        sqlx::query("INSERT INTO cve_search_fts(cve_search_fts) VALUES('rebuild')")
            .execute(&mut connection)
            .await
            .unwrap();
        check_fts5_integrity(&mut connection, "cve_search_fts")
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn rebuild_search_reports_missing_fts_objects() {
        let mut connection = SqliteConnection::connect("sqlite::memory:").await.unwrap();
        assert!(rebuild_search(&mut connection).await.is_err());
    }

    #[tokio::test]
    async fn missing_schema_reports_rebuild_required() {
        let mut connection = SqliteConnection::connect("sqlite::memory:").await.unwrap();
        let error = check_required_schema(&mut connection).await.unwrap_err();
        assert!(error.to_string().contains("database rebuild required"));
    }

    #[tokio::test]
    async fn fresh_schema_search_plans_keep_using_specialized_indexes() {
        let mut connection = SqliteConnection::connect("sqlite::memory:").await.unwrap();
        super::super::schema::initialize(&mut connection)
            .await
            .unwrap();

        for (label, query, expected) in [
            (
                "updated date search",
                "EXPLAIN QUERY PLAN SELECT cve_id FROM cve WHERE updated_at >= '2026-01-01' ORDER BY updated_at DESC, cve_id DESC LIMIT 20",
                "idx_cve_updated_at_cve_id",
            ),
            (
                "CWE search",
                "EXPLAIN QUERY PLAN SELECT c.cve_id FROM cve_cwe link JOIN cve c ON c.id=link.cve_db_id WHERE link.cwe_id=79 LIMIT 20",
                "idx_cve_cwe_cwe_id_cve_db_id",
            ),
            (
                "affected exact search",
                "EXPLAIN QUERY PLAN SELECT cve_db_id FROM cve_affected WHERE vendor='Acme' AND product='widget' LIMIT 20",
                "idx_cve_affected_vendor_product_cve_db_id",
            ),
            (
                "CVSS severity search",
                "EXPLAIN QUERY PLAN SELECT cve_db_id FROM cve_cvss WHERE base_severity='CRITICAL' AND base_score>=9 LIMIT 20",
                "idx_cve_cvss_severity_score",
            ),
        ] {
            let details = sqlx::query(query)
                .fetch_all(&mut connection)
                .await
                .unwrap()
                .into_iter()
                .map(|row| row.try_get::<String, _>("detail").unwrap())
                .collect::<Vec<_>>();
            assert!(
                details.iter().any(|detail| detail.contains(expected)),
                "{label} did not use {expected}: {details:?}"
            );
        }

        let fts_details = sqlx::query(
            "EXPLAIN QUERY PLAN SELECT cve_id FROM cve_summary_fts WHERE cve_summary_fts MATCH 'kernel' LIMIT 20",
        )
        .fetch_all(&mut connection)
        .await
        .unwrap()
        .into_iter()
        .map(|row| row.try_get::<String, _>("detail").unwrap())
        .collect::<Vec<_>>();
        assert!(
            fts_details
                .iter()
                .any(|detail| detail.contains("VIRTUAL TABLE INDEX")),
            "FTS search did not use the FTS5 virtual index: {fts_details:?}"
        );
    }
}
