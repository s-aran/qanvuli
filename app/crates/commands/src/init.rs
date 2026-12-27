use super::common::{
    CVE_DELTA_CURSOR_METADATA_KEY, CveArchiveOwnership, DownloadedAsset, IngestProgress,
    IngestProgressCallback, OSV_SOURCE_PREFIX_HELP, OsvImportMode, OsvImportSelection,
    ReleaseAssetKind, cleanup_processed_cve_archive, connect_database, cve_full_asset_cursor,
    download_latest_asset_with_source_with_progress, download_osv_selection_from_gcs,
    import_cve_zip_bulk_with_index_signal, import_downloaded_osv_selection, redact_database_url,
    sync_capec_catalog, sync_cwe_catalog, sync_risk_feeds,
};
use chrono::{DateTime, Utc};
use qanvuli_core::database::{
    DatabaseReplacement, RecoveryAction, candidate_database_path, recover_interrupted_replacement,
    remove_interrupted_replacement_candidates, remove_sqlite_database_files, sqlite_database_url,
};
use std::path::PathBuf;
use std::time::Instant;

/// CLI arguments for `qanvuli init`.
#[derive(Debug, Default, clap::Args)]
#[command(after_help = OSV_SOURCE_PREFIX_HELP)]
pub struct Args {
    /// Print detailed logs instead of progress bars.
    #[arg(long)]
    no_progress: bool,
    /// Import this CVE archive instead of downloading one.
    #[arg(long, value_name = "PATH")]
    zip: Option<PathBuf>,
    /// Import at most this many archive chunks.
    #[arg(long, value_name = "N")]
    max_chunks: Option<usize>,
    /// Keep an automatically downloaded CVE archive after import. Has no effect on --zip.
    #[arg(long, conflicts_with = "eager_cleanup")]
    keep: bool,
    /// Remove owned download archives as soon as each import phase succeeds.
    #[arg(short = 'C', long = "eager-cleanup", conflicts_with = "keep")]
    eager_cleanup: bool,
    /// Delete existing database files before building. A failure then leaves no usable database.
    #[arg(short = 'D', long = "delete-existing", verbatim_doc_comment)]
    delete_existing: bool,
    /// Import all OSV source databases.
    #[arg(long)]
    osv_all: bool,
    #[arg(long = "osv-source", value_name = "PREFIX", hide = true)]
    osv_prefixes: Vec<String>,
}

impl Args {
    /// Returns whether the CLI should render modern progress output.
    pub fn use_progress(&self) -> bool {
        !self.no_progress
    }

    /// Returns the remote resources fetched during initialization.
    pub fn download_targets(&self) -> Vec<String> {
        let mut targets = Vec::new();
        if self.zip.is_none() {
            targets.push("CVE full archive".to_owned());
        }
        let selection = OsvImportSelection::default_init(self.osv_all, &self.osv_prefixes);
        targets.push(format!("OSV snapshots ({})", selection.description()));
        targets.extend([
            "CWE catalog".to_owned(),
            "CAPEC catalog".to_owned(),
            "CISA KEV feed".to_owned(),
            "FIRST EPSS feed".to_owned(),
        ]);
        targets
    }
}

/// Builds and installs a replacement vulnerability database.
pub async fn run(db_url: &str, args: Args) -> Result<(), String> {
    run_with_progress(db_url, args, None).await
}

/// Builds and installs a replacement database while reporting progress.
pub async fn run_with_cli_progress(
    db_url: &str,
    args: Args,
    progress: IngestProgressCallback,
) -> Result<(), String> {
    run_with_progress(db_url, args, Some(progress)).await
}

async fn run_with_progress(
    db_url: &str,
    args: Args,
    progress: Option<IngestProgressCallback>,
) -> Result<(), String> {
    let target = super::common::database::sqlite_file_path(db_url).ok_or_else(|| {
        "full database replacement requires a file-backed SQLite database".to_owned()
    })?;
    if args.delete_existing {
        let candidates = remove_interrupted_replacement_candidates(&target).map_err(|error| {
            format!("failed to remove interrupted replacement candidates: {error}")
        })?;
        for candidate in candidates {
            eprintln!(
                "init: removed interrupted replacement candidate {} because --delete-existing was specified",
                candidate.display()
            );
        }
    }
    for action in recover_interrupted_replacement(&target)
        .map_err(|error| format!("failed to inspect interrupted database replacements: {error}"))?
    {
        match action {
            RecoveryAction::RestoredBackup(path) => eprintln!(
                "init: restored interrupted replacement backup {} to {}",
                path.display(),
                target.display()
            ),
            RecoveryAction::StaleBackup(path) => {
                if args.delete_existing {
                    eprintln!(
                        "init: warning: stale replacement backup remains at {}",
                        path.display()
                    );
                    eprintln!("init: --delete-existing will still delete the active database");
                    eprintln!(
                        "init: inspect and remove the stale backup manually if it is no longer needed"
                    );
                    continue;
                }
                eprintln!("init: warning: active database is present and was left unchanged");
                eprintln!(
                    "init: stale replacement backup remains at {}",
                    path.display()
                );
                eprintln!("init: inspect and remove it manually if it is no longer needed");
            }
        }
    }
    if args.delete_existing {
        eprintln!(
            "init: deleting the active database before downloading and building the replacement"
        );
        eprintln!(
            "init: this minimizes peak disk usage, but can disrupt another running initialization"
        );
        eprintln!("init: any subsequent failure leaves no usable database");
        remove_sqlite_database_files(&target)
            .map_err(|error| format!("failed to remove existing database before init: {error}"))?;
    }

    let (asset_path, cve_delta_cursor, archive_ownership) = if let Some(zip) = args.zip {
        emit_init_progress(&progress, &zip.display().to_string(), "using local zip");
        let cursor = cve_full_asset_cursor(&zip);
        (zip, cursor, CveArchiveOwnership::UserSupplied)
    } else {
        let asset = download_latest_asset_with_source_with_progress(
            ReleaseAssetKind::All,
            progress.clone(),
            "init".to_owned(),
        )
        .await?;
        let cursor = downloaded_archive_cursor(&asset);
        (asset.path, cursor, CveArchiveOwnership::Downloaded)
    };

    let candidate_path = candidate_database_path(&target)
        .map_err(|error| format!("failed to create replacement path: {error}"))?;
    let candidate_url = sqlite_database_url(&candidate_path)
        .map_err(|error| format!("failed to create replacement database URL: {error}"))?;
    emit_init_progress(
        &progress,
        &asset_path.display().to_string(),
        "building replacement database",
    );
    eprintln!(
        "init: building replacement database beside {}",
        redact_database_url(db_url)
    );
    let db = match connect_database(&candidate_url).await {
        Ok(db) => db,
        Err(error) => {
            return Err(with_candidate_cleanup(error, &candidate_path));
        }
    };
    let osv_selection = OsvImportSelection::default_init(args.osv_all, &args.osv_prefixes);
    let db_for_build = db.clone();
    let asset_for_build = asset_path.clone();
    let progress_for_build = progress.clone();
    let max_chunks = args.max_chunks;
    let eager_cleanup = args.eager_cleanup;
    let archive_ownership_for_build = archive_ownership;
    let build_result = async move {
        emit_init_progress(
            &progress_for_build,
            &asset_for_build.display().to_string(),
            "importing CVE chunks",
        );
        db_for_build
            .initialize()
            .await
            .map_err(|error| format!("failed to initialize replacement schema: {error}"))?;
        let (index_started_tx, index_started_rx) = tokio::sync::oneshot::channel();
        let osv_download_task = tokio::spawn(async move {
            index_started_rx.await.map_err(|_| {
                "CVE import ended before index construction; OSV download was not started"
                    .to_owned()
            })?;
            eprintln!("init: CVE index construction started; beginning OSV prefetch");
            download_osv_selection_from_gcs(
                "init",
                osv_selection,
                None,
                super::common::OSV_DOWNLOAD_BUDGET,
            )
            .await
        });
        let cve_result = import_cve_zip_bulk_with_index_signal(
            db_for_build.clone(),
            "all",
            &asset_for_build,
            max_chunks,
            index_started_tx,
            progress_for_build.clone(),
        )
        .await;
        if let Err(error) = cve_result {
            return Err(abort_osv_prefetch(error, osv_download_task).await);
        }
        if max_chunks.is_none() {
            let cve_delta_cursor = cve_delta_cursor.ok_or_else(|| {
                "cannot determine the full CVE archive timestamp from its release or filename"
                    .to_owned()
            })?;
            db_for_build
                .set_metadata_value(
                    CVE_DELTA_CURSOR_METADATA_KEY,
                    &cve_delta_cursor.to_rfc3339(),
                )
                .await
                .map_err(|error| format!("failed to store CVE delta cursor: {error}"))?;
        }
        if eager_cleanup {
            cleanup_processed_cve_archive(&asset_for_build, archive_ownership_for_build, false)
                .map_err(|error| {
                    format!("failed to eagerly remove processed CVE archive: {error}")
                })?;
        }
        let osv_download_result = osv_download_task
            .await
            .map_err(|error| format!("OSV download task failed: {error}"))?;
        emit_init_progress(
            &progress_for_build,
            &asset_for_build.display().to_string(),
            "synchronizing CWE catalog",
        );
        sync_cwe_catalog(db_for_build.clone()).await?;
        emit_init_progress(
            &progress_for_build,
            &asset_for_build.display().to_string(),
            "synchronizing CAPEC catalog",
        );
        sync_capec_catalog(db_for_build.clone()).await?;
        emit_init_progress(
            &progress_for_build,
            &asset_for_build.display().to_string(),
            "importing OSV advisories",
        );
        import_downloaded_osv_selection(
            db_for_build.clone(),
            osv_download_result?,
            OsvImportMode::InitialReplacement,
            eager_cleanup,
            super::common::OSV_IMPORT_TIMEOUT,
        )
        .await?;
        emit_init_progress(
            &progress_for_build,
            &asset_for_build.display().to_string(),
            "synchronizing risk feeds",
        );
        sync_risk_feeds(db_for_build.clone(), "init").await?;
        emit_init_progress(
            &progress_for_build,
            &asset_for_build.display().to_string(),
            "validating replacement database",
        );
        validate_replacement_database(&db_for_build).await
    }
    .await;
    let close_result = db
        .close()
        .await
        .map_err(|error| format!("failed to close replacement database: {error}"));
    if let Err(error) = build_result.and(close_result) {
        return Err(with_candidate_cleanup(error, &candidate_path));
    }
    eprintln!("init: replacement database built successfully");
    emit_init_progress(
        &progress,
        &asset_path.display().to_string(),
        "installing replacement",
    );
    let had_target = target.exists();
    let mut replacement = DatabaseReplacement::new(target.clone(), candidate_path)
        .map_err(|error| format!("failed to prepare database replacement: {error}"))?;
    if had_target {
        eprintln!(
            "init: moving the active database to {}",
            replacement.backup_path().display()
        );
    }
    eprintln!("init: installing replacement database");
    replacement.install().await.map_err(|error| {
        format!("failed to install schema-validated replacement database: {error}")
    })?;
    eprintln!("init: replacement installed successfully");
    if had_target {
        eprintln!("init: removing previous database backup");
    }
    if let Err(error) = replacement.commit() {
        eprintln!("init: warning: replacement is active");
        eprintln!(
            "init: previous database remains at {}",
            replacement.backup_path().display()
        );
        eprintln!("init: inspect and remove it manually after confirming the replacement");
        eprintln!("init: cleanup error: {error}");
    }
    if let Err(error) = cleanup_processed_cve_archive(&asset_path, archive_ownership, args.keep) {
        eprintln!(
            "init: replacement installed, but failed to remove processed archive {}: {error}",
            asset_path.display()
        );
    }
    Ok(())
}

/// Chooses where the first `update` resumes after installing a downloaded full archive.
///
/// The archive is a midnight snapshot that may be published hours later. Resuming from its
/// nominal date re-applies idempotent deltas instead of skipping those hours.
fn downloaded_archive_cursor(asset: &DownloadedAsset) -> Option<DateTime<Utc>> {
    cve_full_asset_cursor(&asset.path).or(asset.published_at)
}

async fn abort_osv_prefetch<T>(
    cve_error: String,
    osv_download_task: tokio::task::JoinHandle<Result<T, String>>,
) -> String
where
    T: Send + 'static,
{
    osv_download_task.abort();
    let _ = osv_download_task.await;
    cve_error
}

fn with_candidate_cleanup(error: String, candidate: &std::path::Path) -> String {
    match remove_sqlite_database_files(candidate) {
        Ok(()) => error,
        Err(cleanup_error) => format!(
            "{error}; additionally failed to remove replacement candidate {} and its sidecars: {cleanup_error}",
            candidate.display()
        ),
    }
}

async fn validate_replacement_database(
    db: &qanvuli_core::database::SqlxDatabase,
) -> Result<(), String> {
    let validation_started = Instant::now();
    eprintln!("init: checking replacement schema and search sentinels");
    // Init uses bounded sentinels; full scans remain available through `db check`.
    db.check_search_integrity_quick().await.map_err(|error| {
        format!("replacement database schema/search validation failed: {error}")
    })?;
    eprintln!(
        "init: replacement schema/search validation completed in {:?}",
        validation_started.elapsed()
    );
    Ok(())
}

fn emit_init_progress(progress: &Option<IngestProgressCallback>, asset: &str, phase: &'static str) {
    if let Some(progress) = progress {
        progress(IngestProgress {
            label: "init".to_owned(),
            asset: asset.to_owned(),
            phase: phase.to_owned(),
            total_files: 0,
            written_files: 0,
            failed_files: 0,
        });
    }
}

/// Runs initialization with default CLI arguments.
pub async fn run_default(db_url: &str) -> Result<(), String> {
    run(db_url, Args::default()).await
}

/// Runs default initialization and reports progress through the callback.
pub async fn run_default_with_progress(
    db_url: &str,
    progress: IngestProgressCallback,
) -> Result<(), String> {
    run_with_progress(db_url, Args::default(), Some(progress)).await
}

/// Runs default initialization with progress and optional archive retention.
pub async fn run_default_with_progress_and_keep(
    db_url: &str,
    progress: IngestProgressCallback,
    keep: bool,
) -> Result<(), String> {
    run_with_progress(
        db_url,
        Args {
            keep,
            ..Args::default()
        },
        Some(progress),
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn downloaded_archive_cursor_uses_the_snapshot_date_not_the_release_time() {
        let published_at = "2099-01-02T05:30:00Z".parse().unwrap();
        let asset = |name: &str| DownloadedAsset {
            path: PathBuf::from(name),
            downloaded: true,
            published_at: Some(published_at),
        };
        assert_eq!(
            downloaded_archive_cursor(&asset("2099-01-02_all_CVEs_at_midnight.zip.zip")),
            Some("2099-01-02T00:00:00Z".parse().unwrap())
        );
        assert_eq!(
            downloaded_archive_cursor(&asset("renamed.zip")),
            Some(published_at)
        );
    }
    use clap::{CommandFactory, Parser};
    use qanvuli_core::database::{OsvRawRecord, SqlxDatabase};
    use sqlx::{Connection, Executor};
    use std::io::Write;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };

    #[derive(Parser)]
    struct InitCli {
        #[command(flatten)]
        args: Args,
    }

    #[test]
    fn destructive_option_uses_only_uppercase_d_and_delete_existing() {
        assert!(
            InitCli::try_parse_from(["init", "-D"])
                .unwrap()
                .args
                .delete_existing
        );
        assert!(
            InitCli::try_parse_from(["init", "--delete-existing"])
                .unwrap()
                .args
                .delete_existing
        );
        assert!(InitCli::try_parse_from(["init", "-r"]).is_err());
        assert!(InitCli::try_parse_from(["init", "--remove-existing-first"]).is_err());
    }

    #[test]
    fn destructive_option_help_states_order_and_failure_risk() {
        let help = InitCli::command().render_long_help().to_string();
        assert!(help.contains("-D, --delete-existing"));
        assert!(help.contains("Delete existing database files before building"));
        assert!(help.contains("failure then leaves no usable database"));
        assert!(help.contains("automatically downloaded CVE archive"));
        assert!(help.contains("Has no effect on --zip"));
    }

    #[test]
    fn eager_cleanup_uses_uppercase_c_and_conflicts_with_keep() {
        assert!(
            InitCli::try_parse_from(["init", "-C"])
                .unwrap()
                .args
                .eager_cleanup
        );
        assert!(
            InitCli::try_parse_from(["init", "--eager-cleanup"])
                .unwrap()
                .args
                .eager_cleanup
        );
        assert!(InitCli::try_parse_from(["init", "-C", "--keep"]).is_err());

        let help = InitCli::command().render_long_help().to_string();
        assert!(help.contains("-C, --eager-cleanup"));
        assert!(help.contains("as soon as each import phase succeeds"));
    }

    #[test]
    fn init_local_zip_is_preserved_after_successful_processing_without_keep() {
        let path = std::env::temp_dir().join(format!(
            "qanvuli-init-user-owned-{}-{}.zip",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or_default()
        ));
        std::fs::write(&path, b"user owned").unwrap();

        cleanup_processed_cve_archive(&path, CveArchiveOwnership::UserSupplied, false).unwrap();

        assert!(path.exists());
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn only_no_progress_disables_modern_progress() {
        assert!(Args::default().use_progress());
        assert!(
            Args {
                keep: true,
                ..Args::default()
            }
            .use_progress()
        );
        assert!(
            !Args {
                no_progress: true,
                ..Args::default()
            }
            .use_progress()
        );
    }

    #[test]
    fn download_targets_describe_the_initialization_fetches() {
        let targets = Args::default().download_targets();
        assert!(targets.iter().any(|target| target == "CVE full archive"));
        assert!(
            targets
                .iter()
                .any(|target| target.starts_with("OSV snapshots"))
        );
        assert!(targets.iter().any(|target| target == "FIRST EPSS feed"));

        let local_targets = Args {
            zip: Some(PathBuf::from("cves.zip")),
            ..Args::default()
        }
        .download_targets();
        assert!(
            !local_targets
                .iter()
                .any(|target| target == "CVE full archive")
        );
    }

    #[tokio::test]
    async fn failed_cve_import_aborts_and_awaits_osv_prefetch() {
        struct DropSignal(Arc<AtomicBool>);

        impl Drop for DropSignal {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }

        let dropped = Arc::new(AtomicBool::new(false));
        let task_dropped = dropped.clone();
        let osv_download_task = tokio::spawn(async move {
            let _drop_signal = DropSignal(task_dropped);
            std::future::pending::<()>().await;
            Ok::<(), String>(())
        });
        tokio::task::yield_now().await;

        let error = abort_osv_prefetch("CVE import failed".to_owned(), osv_download_task).await;

        assert_eq!(error, "CVE import failed");
        assert!(dropped.load(Ordering::SeqCst));
    }

    fn temporary_database(label: &str) -> (PathBuf, String) {
        let path = std::env::temp_dir().join(format!(
            "qanvuli-init-{label}-{}-{}.sqlite",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or_default()
        ));
        let url = format!("sqlite://{}?mode=rwc", path.display());
        (path, url)
    }

    async fn initialized_database(label: &str) -> (PathBuf, String, SqlxDatabase) {
        let (path, url) = temporary_database(label);
        let database = SqlxDatabase::connect(&url).await.unwrap();
        database.initialize().await.unwrap();
        (path, url, database)
    }

    #[tokio::test]
    async fn replacement_validation_accepts_a_consistent_database() {
        let (path, _, database) = initialized_database("valid-replacement").await;
        validate_replacement_database(&database).await.unwrap();
        database.close().await.unwrap();
        remove_sqlite_database_files(&path).unwrap();
    }

    #[tokio::test]
    async fn replacement_validation_rejects_a_missing_osv_fts_row() {
        let (path, url, database) = initialized_database("missing-osv-fts").await;
        database
            .import_osv_record(OsvRawRecord {
                source_path: Some("fixture.json".to_owned()),
                raw_json:
                    r#"{"id":"OSV-TEST-1","modified":"2026-01-01T00:00:00Z","summary":"fixture"}"#
                        .to_owned(),
            })
            .await
            .unwrap();
        database.close().await.unwrap();
        let mut connection = sqlx::SqliteConnection::connect(&url).await.unwrap();
        connection
            .execute("DELETE FROM osv_text_fts WHERE osv_id='OSV-TEST-1'")
            .await
            .unwrap();
        connection.close().await.unwrap();
        let database = SqlxDatabase::connect(&url).await.unwrap();
        let error = validate_replacement_database(&database).await.unwrap_err();
        assert!(error.contains("OSV text FTS"));
        database.close().await.unwrap();
        remove_sqlite_database_files(&path).unwrap();
    }

    #[tokio::test]
    async fn replacement_validation_rejects_a_missing_cve_fts_row() {
        let (path, url, database) = initialized_database("missing-cve-fts").await;
        database
            .import_cve_raw_json(
                r#"{"cveMetadata":{"cveId":"CVE-2099-0001","state":"PUBLISHED","datePublished":"2099-01-01T00:00:00Z","dateUpdated":"2099-01-01T00:00:00Z"},"containers":{"cna":{"title":"fixture"}}}"#.to_owned(),
            )
            .await
            .unwrap();
        database.close().await.unwrap();
        let mut connection = sqlx::SqliteConnection::connect(&url).await.unwrap();
        connection
            .execute("DELETE FROM cve_summary_fts WHERE cve_id='CVE-2099-0001'")
            .await
            .unwrap();
        connection.close().await.unwrap();
        let database = SqlxDatabase::connect(&url).await.unwrap();
        let error = validate_replacement_database(&database).await.unwrap_err();
        assert!(error.contains("CVE summary FTS"));
        database.close().await.unwrap();
        remove_sqlite_database_files(&path).unwrap();
    }

    #[tokio::test]
    async fn failed_full_init_preserves_the_existing_database_by_default() {
        let directory = std::env::temp_dir().join(format!(
            "qanvuli-init-replacement-{}-{}",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or_default()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        let database_path = directory.join("database.sqlite");
        let archive_path = directory.join("broken.zip");
        std::fs::write(&database_path, b"last known good database bytes").unwrap();
        let archive_file = std::fs::File::create(&archive_path).unwrap();
        let mut archive = zip::ZipWriter::new(archive_file);
        archive
            .start_file(
                "cves/2099/CVE-2099-0001.json",
                zip::write::SimpleFileOptions::default(),
            )
            .unwrap();
        archive.write_all(b"{not valid JSON").unwrap();
        archive.finish().unwrap();
        let url = format!("sqlite://{}?mode=rwc", database_path.display());
        let error = run_with_progress(
            &url,
            Args {
                zip: Some(archive_path.clone()),
                ..Args::default()
            },
            None,
        )
        .await
        .unwrap_err();
        assert!(error.contains("failed") || error.contains("invalid"));
        assert_eq!(
            std::fs::read(&database_path).unwrap(),
            b"last known good database bytes"
        );
        assert!(archive_path.exists());
        assert!(std::fs::read_dir(&directory).unwrap().all(|entry| {
            !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .contains(".qanvuli-new-")
        }));
        let _ = std::fs::remove_dir_all(directory);
    }

    #[tokio::test]
    async fn failed_destructive_init_removes_the_existing_database() {
        let directory = std::env::temp_dir().join(format!(
            "qanvuli-init-preserved-replacement-{}-{}",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or_default()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        let database_path = directory.join("database.sqlite");
        let archive_path = directory.join("broken.zip");
        std::fs::write(&database_path, b"last known good database bytes").unwrap();
        let archive_file = std::fs::File::create(&archive_path).unwrap();
        let mut archive = zip::ZipWriter::new(archive_file);
        archive
            .start_file(
                "cves/2099/CVE-2099-0001.json",
                zip::write::SimpleFileOptions::default(),
            )
            .unwrap();
        archive.write_all(b"{not valid JSON").unwrap();
        archive.finish().unwrap();
        let url = format!("sqlite://{}?mode=rwc", database_path.display());
        run_with_progress(
            &url,
            Args {
                zip: Some(archive_path),
                keep: true,
                delete_existing: true,
                ..Args::default()
            },
            None,
        )
        .await
        .unwrap_err();
        assert!(!database_path.exists());
        assert!(std::fs::read_dir(&directory).unwrap().all(|entry| {
            !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .contains(".qanvuli-new-")
        }));
        let _ = std::fs::remove_dir_all(directory);
    }

    #[tokio::test]
    async fn destructive_init_discards_an_interrupted_candidate_before_rebuilding() {
        let directory = std::env::temp_dir().join(format!(
            "qanvuli-init-discard-candidate-{}-{}",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or_default()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        let database_path = directory.join("database.sqlite");
        let archive_path = directory.join("broken.zip");
        let candidate = candidate_database_path(&database_path).unwrap();
        std::fs::write(&database_path, b"old database").unwrap();
        std::fs::write(&candidate, b"interrupted replacement").unwrap();
        let archive_file = std::fs::File::create(&archive_path).unwrap();
        let mut archive = zip::ZipWriter::new(archive_file);
        archive
            .start_file(
                "cves/2099/CVE-2099-0001.json",
                zip::write::SimpleFileOptions::default(),
            )
            .unwrap();
        archive.write_all(b"{not valid JSON").unwrap();
        archive.finish().unwrap();
        let url = format!("sqlite://{}?mode=rwc", database_path.display());

        run_with_progress(
            &url,
            Args {
                zip: Some(archive_path),
                delete_existing: true,
                ..Args::default()
            },
            None,
        )
        .await
        .unwrap_err();

        assert!(!candidate.exists());
        assert!(!database_path.exists());
        let _ = std::fs::remove_dir_all(directory);
    }
}
