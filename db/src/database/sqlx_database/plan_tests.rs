//! Checks the query plans of the main searches and sort orders.
//!
//! The statements are recorded while the public search functions run, so a change to a search is
//! always checked in the form that SQLite really receives.
use super::*;
use libsqlite3_sys as ffi;
use std::{
    ffi::{CStr, c_int, c_uint, c_void},
    sync::Mutex,
};

/// Row statistics of a full database. An imported database has these, and they change the plans:
/// without them SQLite uses covering indexes that it ignores once the tables are analyzed.
const FULL_DATABASE_STATISTICS: &str = "
    ANALYZE;
    DELETE FROM sqlite_stat1;
    INSERT INTO sqlite_stat1 (tbl,idx,stat) VALUES
    ('cve','idx_cve_updated_at_cve_id','393887 3 1'),
    ('cve','idx_cve_published_at_cve_id','393887 2 1'),
    ('cve','sqlite_autoindex_cve_1','393887 1'),
    ('cve_affected','idx_cve_affected_vendor_product_cve_db_id','606524 24 8 1'),
    ('cve_affected','idx_cve_affected_cve_db_id','606524 2'),
    ('cve_cvss','idx_cve_cvss_severity_score','218848 36475 1422'),
    ('cve_cvss','idx_cve_cvss_cve_db_id','218848 2'),
    ('cve_cwe','idx_cve_cwe_cwe_id_cve_db_id','171147 221 1'),
    ('cve_cwe','sqlite_autoindex_cve_cwe_1','171147 2 1'),
    ('cve_summary_index','sqlite_autoindex_cve_summary_index_1','393887 1'),
    ('ssvc_assessments','idx_ssvc_decision_points','187310 62437 31219 15610 1'),
    ('ssvc_assessments','sqlite_autoindex_ssvc_assessments_1','187310 1 1 1');
    ANALYZE sqlite_schema;";

/// More rows than the search keeps as an ID list, so that broad filters take the broad path.
const ROWS: &str = "
    WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<5000)
    INSERT INTO cve (id,cve_id,state,published_at,updated_at,serial,title,description_en,reference_text,raw_json)
    SELECT i,'CVE-2024-'||(1000+i),i%50=0,date('2020-01-01','+'||i||' hours'),date('2021-01-01','+'||i||' hours'),i,
           'common'||iif(i%1000=0,' unusual',''),'','https://example.com','{}' FROM n;
    INSERT INTO cve_affected (cve_db_id,vendor,product,version_text,raw_json)
    SELECT id,'vendor','product','','[]' FROM cve;
    INSERT INTO cve_cvss (cve_db_id,version,base_score,base_severity,raw_json)
    SELECT id,'3.1',id%10,'HIGH','' FROM cve;
    INSERT INTO cwe (id,description) VALUES (79,'');
    INSERT INTO cve_cwe (cve_db_id,cwe_id) SELECT id,79 FROM cve;";

type Recorded = Mutex<Vec<String>>;

unsafe extern "C" fn record_statement(
    _event: c_uint,
    recorded: *mut c_void,
    statement: *mut c_void,
    _text: *mut c_void,
) -> c_int {
    // SAFETY: SQLite passes the pointer given to `sqlite3_trace_v2`, which outlives the trace,
    // and the running statement. The expanded text is ours to free.
    unsafe {
        let sql = ffi::sqlite3_expanded_sql(statement.cast());
        if !sql.is_null() {
            let text = CStr::from_ptr(sql).to_string_lossy().into_owned();
            ffi::sqlite3_free(sql.cast());
            (*recorded.cast::<Recorded>()).lock().unwrap().push(text);
        }
    }
    0
}

struct PlanChecker {
    db: SqlxDatabase,
    recorded: &'static Recorded,
}

impl PlanChecker {
    async fn new() -> Self {
        let db = SqlxDatabase::connect("sqlite::memory:").await.unwrap();
        db.initialize_schema().await.unwrap();
        let recorded: &'static Recorded = Box::leak(Box::default());
        db.writer
            .with_connection(|connection| {
                Box::pin(async move {
                    sqlx::raw_sql(ROWS).execute(&mut *connection).await?;
                    Ok(())
                })
            })
            .await
            .unwrap();
        db.rebuild_cve_search().await.unwrap();
        db.writer
            .with_connection(|connection| {
                Box::pin(async move {
                    sqlx::raw_sql(FULL_DATABASE_STATISTICS)
                        .execute(&mut *connection)
                        .await?;
                    let mut handle = connection.lock_handle().await?;
                    // SAFETY: The handle is locked, and `recorded` is never freed.
                    let result = unsafe {
                        ffi::sqlite3_trace_v2(
                            handle.as_raw_handle().as_ptr().cast(),
                            ffi::SQLITE_TRACE_STMT as c_uint,
                            Some(record_statement),
                            std::ptr::from_ref(recorded).cast_mut().cast(),
                        )
                    };
                    assert_eq!(result, ffi::SQLITE_OK);
                    Ok(())
                })
            })
            .await
            .unwrap();
        Self { db, recorded }
    }

    /// Returns the plan of every statement that `search` ran, except the ones FTS5 runs itself.
    async fn plan<T>(&self, search: impl Future<Output = Result<T, sqlx::Error>>) -> Vec<String> {
        self.recorded.lock().unwrap().clear();
        search.await.unwrap();
        let statements = std::mem::take(&mut *self.recorded.lock().unwrap());
        self.db
            .writer
            .with_connection(|connection| {
                Box::pin(async move {
                    let mut plan = Vec::new();
                    for statement in statements {
                        if statement.contains("'main'.") || statement.contains("sqlite_master") {
                            continue;
                        }
                        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
                            "EXPLAIN QUERY PLAN {statement}"
                        )))
                        .fetch_all(&mut *connection)
                        .await?;
                        for row in rows {
                            plan.push(row.try_get("detail")?);
                        }
                    }
                    Ok(plan)
                })
            })
            .await
            .unwrap()
    }
}

/// Tables with few rows, and intermediate results, which hold only narrow columns.
const CHEAP_TO_SCAN: [&str; 9] = [
    "page",
    "hit",
    "candidates",
    "input",
    "unpublished",
    "cwe",
    "cve_zip_file",
    "db_sources",
    "kev_entries",
];

/// Indexes that yield the requested order, so that a walk ends once the page is full.
const ORDERED_WALKS: [&str; 7] = [
    CVE_PUBLISHED,
    CVE_UPDATED,
    "sqlite_autoindex_cve_1",
    "idx_osv_published_asc",
    "idx_osv_published_desc",
    "idx_osv_modified_osv_id",
    "sqlite_autoindex_osv_advisories_1",
];
const CVE_PUBLISHED: &str = "idx_cve_published_at_cve_id";
const CVE_UPDATED: &str = "idx_cve_updated_at_cve_id";
const NAMES: &str = "SCAN affected USING COVERING INDEX idx_cve_affected_names";
const SCORES: &str = "USING COVERING INDEX idx_cve_cvss_scores";
const FULL_SORT: &str = "USE TEMP B-TREE FOR ORDER BY";

/// Rows of the main tables embed raw JSON. A plan may walk them in page order or look them up by
/// key, but a complete scan has to stay on a covering index.
fn assert_plan(label: &str, plan: &[String], expected: &[&str]) {
    assert!(!plan.is_empty(), "{label}: no statement was recorded");
    for step in plan {
        let Some(scan) = step.strip_prefix("SCAN ") else {
            continue;
        };
        let table = scan.split(' ').next().unwrap();
        let index = scan.split_once("USING INDEX ").map(|(_, index)| index);
        assert!(
            scan.contains("USING COVERING INDEX")
                || scan.contains("VIRTUAL TABLE")
                || CHEAP_TO_SCAN.contains(&table)
                || index.is_some_and(|index| ORDERED_WALKS.contains(&index)),
            "{label}: reads every row of a wide table: {step}\n{plan:#?}"
        );
    }
    for expected in expected {
        assert!(
            plan.iter().any(|step| step.contains(expected)),
            "{label}: expected {expected}\n{plan:#?}"
        );
    }
}

#[tokio::test]
async fn main_searches_do_not_scan_wide_rows() {
    let checker = PlanChecker::new().await;
    let db = &checker.db;
    let scope = CveStateScope::PublishedOnly;
    let cwe = ["CWE-79".to_owned()];
    macro_rules! check {
        ($label:expr, $search:expr, $expected:expr) => {
            assert_plan($label, &checker.plan($search).await, &$expected)
        };
    }

    for (label, vendor, product, vendor_exact, product_exact, expected) in [
        ("product", None, Some("product"), None, None, NAMES),
        ("vendor", Some("vendor"), None, None, None, NAMES),
        (
            "vendor and product",
            Some("vendor"),
            Some("product"),
            None,
            None,
            NAMES,
        ),
        ("exact product", None, None, None, Some("product"), NAMES),
        (
            "exact vendor",
            None,
            None,
            Some("vendor"),
            None,
            "SEARCH affected USING COVERING INDEX idx_cve_affected_vendor_product_cve_db_id",
        ),
    ] {
        check!(
            label,
            db.search_cve_summaries_by_vendor_product_exact_with_state_scope(
                vendor,
                product,
                vendor_exact,
                product_exact,
                false,
                scope,
                20,
                0
            ),
            [expected]
        );
        check!(
            &format!("{label} by CVSS"),
            db.search_cve_summaries_by_product_cvss_exact_with_state_scope(
                vendor,
                product,
                vendor_exact,
                product_exact,
                Some(7.0),
                None,
                None,
                None,
                scope,
                20,
                0
            ),
            [SCORES]
        );
    }
    check!(
        "product count",
        db.count_cve_summaries_by_vendor_product_with_state_scope(None, Some("product"), scope),
        [NAMES, "idx_cve_rejected"]
    );
    check!(
        "affected component",
        db.search_cve_summaries_by_affected_component_with_state_scope(
            SqlxAffectedComponentSearch {
                vendor: None,
                component: "product".to_owned(),
                published_since: None,
                updated_since: None,
                state_scope: scope,
                limit: 20,
                offset: 0
            }
        ),
        ["SCAN a USING COVERING INDEX idx_cve_affected_names"]
    );
    check!(
        "package",
        db.query_package_matches("PyPI", "product", "1.0", None),
        [NAMES, "idx_osv_package_identity"]
    );

    check!(
        "text",
        db.search_cve_summaries_free_text_with_state_scope("common", scope, 20, 0),
        ["cve_summary_fts VIRTUAL TABLE"]
    );
    check!(
        "text count",
        db.count_cve_summaries_free_text_with_state_scope("common", scope),
        ["idx_cve_rejected"]
    );
    check!(
        "reference",
        db.search_cve_summaries_by_reference_text("example", scope, 20, 0),
        ["cve_summary_fts VIRTUAL TABLE"]
    );
    check!(
        "CWE",
        db.search_cve_summaries_by_cwe_with_state_scope(&cwe, scope, 20, 0),
        [CVE_UPDATED, "idx_cve_cwe_cwe_id_cve_db_id"]
    );
    check!(
        "CWE count",
        db.count_cve_summaries_by_cwe_with_state_scope(&cwe, scope),
        ["idx_cve_rejected"]
    );
    check!(
        "CVE ID prefix",
        db.search_cve_summaries_by_cve_id_prefix_with_state_scope("CVE-2024-1", scope, 20, 0),
        ["sqlite_autoindex_cve_1"]
    );

    check!(
        "CVSS score",
        db.search_cve_summaries_by_cvss_with_state_scope(Some(9.0), None, None, None, scope, 20, 0),
        [SCORES]
    );
    check!(
        "CVSS severity",
        db.search_cve_summaries_by_cvss_with_state_scope(
            None,
            None,
            Some("HIGH"),
            None,
            scope,
            20,
            0
        ),
        [SCORES]
    );
    check!(
        "EPSS score",
        db.search_cve_risk_by_epss(Some(0.5), None, scope, 20, 0),
        ["idx_epss_current_scores"]
    );
    check!(
        "EPSS percentile",
        db.search_cve_risk_by_epss(None, Some(0.5), scope, 20, 0),
        ["idx_epss_current_scores"]
    );

    check!(
        "recent updates",
        db.list_recent_updates(None, scope, 20, 0),
        [CVE_UPDATED]
    );
    check!(
        "published range",
        db.search_cve_summaries_by_date_range(
            Some("2020-01-01"),
            Some("2020-05-01"),
            None,
            None,
            scope,
            20,
            0
        ),
        ["SEARCH c USING INDEX idx_cve_published_at_cve_id"]
    );
    check!(
        "updated range",
        db.search_cve_summaries_by_date_range(
            None,
            None,
            Some("2021-01-01"),
            Some("2021-05-01"),
            scope,
            20,
            0
        ),
        ["SEARCH c USING INDEX idx_cve_updated_at_cve_id"]
    );
    check!(
        "database status",
        db.database_status_enriched(),
        ["idx_cve_rejected"]
    );
}

#[tokio::test]
async fn sort_orders_do_not_sort_wide_rows() {
    use CveSummarySortOrder::*;

    let checker = PlanChecker::new().await;
    let db = &checker.db;
    // Every filter except the rare text matches too many CVEs for the search to list them first.
    let filters = [
        ("no filter", SqlxCveSearch::default()),
        (
            "common text",
            SqlxCveSearch {
                text: Some("common".to_owned()),
                ..Default::default()
            },
        ),
        (
            "rare text",
            SqlxCveSearch {
                text: Some("unusual".to_owned()),
                ..Default::default()
            },
        ),
        (
            "product",
            SqlxCveSearch {
                product_like: Some("%product%".to_owned()),
                ..Default::default()
            },
        ),
        (
            "CWE",
            SqlxCveSearch {
                cwe_ids: vec!["CWE-79".to_owned()],
                ..Default::default()
            },
        ),
        (
            "CVE ID prefix",
            SqlxCveSearch {
                cve_id_prefix: Some("CVE-2024-1".to_owned()),
                ..Default::default()
            },
        ),
    ];
    for (sort_order, cve_walk, osv_walk) in [
        (PublishedAsc, Some(CVE_PUBLISHED), "idx_osv_published_asc"),
        (PublishedDesc, Some(CVE_PUBLISHED), "idx_osv_published_desc"),
        (UpdatedAsc, Some(CVE_UPDATED), "idx_osv_modified_osv_id"),
        (UpdatedDesc, Some(CVE_UPDATED), "idx_osv_modified_osv_id"),
        (CveIdAsc, None, "sqlite_autoindex_osv_advisories_1"),
        (CveIdDesc, None, "sqlite_autoindex_osv_advisories_1"),
        (ScoreAsc, None, "sqlite_autoindex_osv_advisories_1"),
        (ScoreDesc, None, "sqlite_autoindex_osv_advisories_1"),
    ] {
        for (name, filter) in &filters {
            let label = format!("{sort_order:?}, {name}");
            let search = SqlxCveSearch {
                sort_order,
                ..filter.clone()
            };
            let plan = checker
                .plan(db.search_cves_advanced(search, false, 50, 0))
                .await;
            assert_plan(&label, &plan, &[]);
            if *name == "rare text" {
                // The few matches are listed first and then read by key.
                assert_plan(&label, &plan, &["SEARCH c USING INTEGER PRIMARY KEY"]);
            } else if let Some(index) = cve_walk {
                assert_plan(&label, &plan, &[&format!("SCAN c USING INDEX {index}")]);
                assert!(
                    !plan.iter().any(|step| step == FULL_SORT),
                    "{label}: {plan:#?}"
                );
            } else {
                // No index has this order, so index entries are sorted before any row is read.
                assert_plan(
                    &label,
                    &plan,
                    &[
                        "SCAN c USING COVERING INDEX",
                        "SCAN page",
                        "SEARCH c USING INTEGER PRIMARY KEY",
                    ],
                );
            }
            if matches!(sort_order, ScoreAsc | ScoreDesc) {
                assert_plan(&label, &plan, &[SCORES]);
            }
        }
        let label = format!("OSV {sort_order:?}");
        let plan = checker
            .plan(db.search_osv_summaries_scoped_sorted(None, &[], None, sort_order, 50, 0))
            .await;
        assert_plan(
            &label,
            &plan,
            &[&format!("SCAN advisory USING INDEX {osv_walk}")],
        );
        assert!(
            !plan.iter().any(|step| step == FULL_SORT),
            "{label}: {plan:#?}"
        );
    }
}
