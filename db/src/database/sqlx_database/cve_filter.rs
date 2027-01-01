//! Shared `WHERE` clause construction for advanced CVE searches and their counts.

use super::*;
use crate::database::timestamps::{search_lower_bound, search_upper_bound};

/// Largest matching-ID set that is loaded up front to drive a search by CVE primary key. Broader
/// filters walk a date index instead: a `cve` row carries its raw JSON, so visiting every match
/// costs far more than testing index entries against the filter's ID set.
const MAX_CANDIDATE_IDS: usize = 4_096;

/// Index that drives a search whose filters match too many CVEs to visit individually.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum CveDriver {
    /// The filters are selective enough for SQLite to start from the matching rows.
    Planner,
    Published,
    Updated,
}

impl CveDriver {
    pub(super) fn index_hint(self) -> &'static str {
        match self {
            Self::Planner => "",
            Self::Published => " INDEXED BY idx_cve_published_at_cve_id",
            Self::Updated => " INDEXED BY idx_cve_updated_at_cve_id",
        }
    }
}

/// A filter that can list its matching `cve.id` values without reading `cve` rows.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum IdSource {
    Text,
    Kev,
    Cwe,
    Capec,
    Affected,
    Cvss,
}

/// Search filters whose identifier lists and FTS expression are already encoded for binding.
///
/// The page query and the count query must select exactly the same rows, so both build their
/// predicates through [`Self::push_predicates`].
pub(super) struct PreparedCveFilters {
    filters: SqlxCveSearch,
    include_rejected: bool,
    kev_only: bool,
    text: Option<String>,
    cwe_ids: Option<String>,
    capec_ids: Option<String>,
    /// Matching IDs of `candidate_source`, encoded for binding, when that source is selective.
    candidates: Option<String>,
    candidate_source: Option<IdSource>,
    text_matches: usize,
}

impl PreparedCveFilters {
    pub(super) fn new(
        filters: SqlxCveSearch,
        include_rejected: bool,
        kev_only: bool,
    ) -> Result<Self, sqlx::Error> {
        Ok(Self {
            text: filters.text.as_deref().and_then(fts_query),
            cwe_ids: encoded_numeric_ids(&filters.cwe_ids, "CWE")?,
            capec_ids: encoded_numeric_ids(&filters.capec_ids, "CAPEC")?,
            filters,
            include_rejected,
            kev_only,
            candidates: None,
            candidate_source: None,
            text_matches: 0,
        })
    }

    /// Loads the matching IDs of the first selective filter, if there is one.
    ///
    /// Each probe stops just past [`MAX_CANDIDATE_IDS`], so broad filters stay cheap to reject.
    pub(super) async fn find_candidates(
        &mut self,
        connection: &mut SqliteConnection,
    ) -> Result<(), sqlx::Error> {
        // Affected and CVSS probes may scan their whole table. Text and identifier filters are
        // narrow enough to check those per CVE instead.
        let probe_child_tables = self.text.is_none() && self.filters.cve_id_prefix.is_none();
        for (source, active) in [
            (IdSource::Text, self.text.is_some()),
            (IdSource::Kev, self.kev_only),
            (IdSource::Cwe, self.cwe_ids.is_some()),
            (IdSource::Capec, self.capec_ids.is_some()),
            (
                IdSource::Affected,
                probe_child_tables && self.has_affected_filter(),
            ),
            (IdSource::Cvss, probe_child_tables && self.has_cvss_filter()),
        ] {
            if !active {
                continue;
            }
            let mut query = QueryBuilder::<Sqlite>::new("");
            self.push_matching_ids(source, &mut query);
            query
                .push(" LIMIT ")
                .push_bind(MAX_CANDIDATE_IDS as i64 + 1);
            let mut ids: Vec<i64> = query
                .build_query_scalar()
                .fetch_all(&mut *connection)
                .await?;
            if source == IdSource::Text {
                self.text_matches = ids.len();
            }
            if ids.len() <= MAX_CANDIDATE_IDS {
                ids.sort_unstable();
                ids.dedup();
                self.candidates = Some(serde_json::to_string(&ids).map_err(|error| {
                    sqlx::Error::Protocol(format!("failed to encode CVE IDs: {error}"))
                })?);
                self.candidate_source = Some(source);
                break;
            }
        }
        Ok(())
    }

    /// Reproduces the tie order of a text match too common to list, without listing it.
    #[cfg(test)]
    pub(super) fn assume_common_text(&mut self) {
        self.text_matches = MAX_CANDIDATE_IDS + 1;
    }

    /// Chooses the index for a search. An index that already yields the requested order lets the
    /// page query stop as soon as the page is full.
    pub(super) fn driver(&self) -> CveDriver {
        let filters = &self.filters;
        if self.candidates.is_some() {
            CveDriver::Planner
        } else if filters.updated_since.is_some() || filters.updated_until.is_some() {
            CveDriver::Updated
        } else if filters.published_since.is_some() || filters.published_until.is_some() {
            CveDriver::Published
        } else if matches!(
            filters.sort_order,
            CveSummarySortOrder::UpdatedAsc | CveSummarySortOrder::UpdatedDesc
        ) {
            CveDriver::Updated
        } else {
            CveDriver::Published
        }
    }

    /// Whether equal timestamps are ordered by plain identifier text, as the date indexes store
    /// them, rather than by the numeric identifier parts.
    pub(super) fn orders_ties_by_index(&self) -> bool {
        match self.filters.sort_order {
            CveSummarySortOrder::UpdatedAsc | CveSummarySortOrder::UpdatedDesc => {
                self.is_unfiltered()
            }
            CveSummarySortOrder::PublishedAsc
            | CveSummarySortOrder::PublishedDesc
            | CveSummarySortOrder::RelationRankAsc
            | CveSummarySortOrder::RelationRankDesc => {
                self.is_unfiltered() || self.text_matches >= FTS_PUBLISHED_INDEX_MIN_CANDIDATES
            }
            _ => false,
        }
    }

    /// Whether only a subset of CVEs can match because of a date or identifier restriction.
    pub(super) fn has_range(&self) -> bool {
        let filters = &self.filters;
        filters.cve_id_prefix.is_some()
            || filters.published_since.is_some()
            || filters.published_until.is_some()
            || filters.updated_since.is_some()
            || filters.updated_until.is_some()
    }

    pub(super) fn include_rejected(&self) -> bool {
        self.include_rejected
    }

    /// Appends a `SELECT` returning the `cve.id` values that satisfy one filter.
    fn push_matching_ids(&self, source: IdSource, query: &mut QueryBuilder<Sqlite>) {
        match source {
            IdSource::Text => {
                // Every writer stores the CVE primary key as the FTS rowid. Reading `cve_id`
                // instead would load the FTS content row of every match.
                query
                    .push("SELECT rowid FROM cve_summary_fts WHERE cve_summary_fts MATCH ")
                    .push_bind(self.text.clone());
            }
            IdSource::Kev => {
                query.push(
                    "SELECT cve.id FROM kev_entries JOIN cve ON cve.cve_id=kev_entries.cve_id",
                );
            }
            IdSource::Cwe => {
                query
                    .push("SELECT cve_cwe.cve_db_id FROM cve_cwe WHERE cve_cwe.cwe_id IN (SELECT value FROM json_each(")
                    .push_bind(self.cwe_ids.clone())
                    .push("))");
            }
            IdSource::Capec => {
                query
                    .push("SELECT cve_cwe.cve_db_id FROM cve_cwe WHERE cve_cwe.cwe_id IN (SELECT capec_cwe.cwe_id FROM capec_cwe WHERE capec_cwe.capec_id IN (SELECT value FROM json_each(")
                    .push_bind(self.capec_ids.clone())
                    .push(")))");
            }
            IdSource::Affected => {
                query.push("SELECT affected.cve_db_id FROM cve_affected AS affected WHERE 1=1");
                self.push_affected_conditions(query);
            }
            IdSource::Cvss => {
                query.push("SELECT cvss.cve_db_id FROM cve_cvss AS cvss WHERE 1=1");
                self.push_cvss_conditions(query);
            }
        }
    }

    fn push_affected_conditions(&self, query: &mut QueryBuilder<Sqlite>) {
        let filters = &self.filters;
        for (condition, value) in [
            (" AND affected.vendor LIKE ", &filters.vendor_like),
            (" AND affected.product LIKE ", &filters.product_like),
            (" AND affected.vendor=", &filters.vendor_exact),
            (" AND affected.product=", &filters.product_exact),
        ] {
            if let Some(value) = value {
                query.push(condition).push_bind(value.clone());
            }
        }
    }

    fn push_cvss_conditions(&self, query: &mut QueryBuilder<Sqlite>) {
        let cvss = &self.filters.cvss;
        if let Some(value) = cvss.min_score {
            query.push(" AND cvss.base_score >= ").push_bind(value);
        }
        if let Some(value) = cvss.max_score {
            query.push(" AND cvss.base_score <= ").push_bind(value);
        }
        if let Some(value) = &cvss.severity {
            query
                .push(" AND lower(cvss.base_severity)=lower(")
                .push_bind(value.clone())
                .push(")");
        }
        if let Some(value) = &cvss.version {
            query.push(" AND cvss.version=").push_bind(value.clone());
        }
    }

    /// Tests CVSS per CVE only where few CVEs reach the test: behind a narrowing filter, or while
    /// filling a date-ordered page with nothing else to satisfy. CVSS versions follow the
    /// publication date, so a version filter could otherwise walk past years of misses.
    fn probes_cvss_per_cve(&self, fills_page: bool) -> bool {
        self.narrows_per_cve()
            || (fills_page
                && self.filters.cvss.version.is_none()
                && self.cwe_ids.is_none()
                && self.capec_ids.is_none()
                && !self.kev_only
                && !self.has_affected_filter()
                && self.filters.ssvc.is_empty())
    }

    fn narrows_per_cve(&self) -> bool {
        self.candidates.is_some() || self.text.is_some() || self.filters.cve_id_prefix.is_some()
    }

    pub(super) fn sort_order(&self) -> CveSummarySortOrder {
        self.filters.sort_order
    }

    fn has_affected_filter(&self) -> bool {
        self.filters.vendor_like.is_some()
            || self.filters.product_like.is_some()
            || self.filters.vendor_exact.is_some()
            || self.filters.product_exact.is_some()
    }

    fn has_cvss_filter(&self) -> bool {
        let cvss = &self.filters.cvss;
        cvss.min_score.is_some()
            || cvss.max_score.is_some()
            || cvss.severity.is_some()
            || cvss.version.is_some()
    }

    /// Whether no predicate other than the record state restricts the result.
    pub(super) fn is_unfiltered(&self) -> bool {
        self.text.is_none()
            && self.filters.cve_id_prefix.is_none()
            && self.cwe_ids.is_none()
            && self.capec_ids.is_none()
            && !self.has_affected_filter()
            && !self.has_cvss_filter()
            && self.filters.ssvc.is_empty()
            && self.filters.published_since.is_none()
            && self.filters.published_until.is_none()
            && self.filters.updated_since.is_none()
            && self.filters.updated_until.is_none()
            && !self.kev_only
    }

    /// Appends ` AND ...` predicates, except the record state, for a statement that aliases `cve`
    /// as `c`. `fills_page` tells whether the statement stops at the first matching rows.
    pub(super) fn push_predicates(&self, query: &mut QueryBuilder<Sqlite>, fills_page: bool) {
        let filters = &self.filters;
        for (condition, value) in [
            (
                " AND c.published_at >= ",
                filters.published_since.as_deref().map(search_lower_bound),
            ),
            (
                " AND c.published_at <= ",
                filters.published_until.as_deref().map(search_upper_bound),
            ),
            (
                " AND c.updated_at >= ",
                filters.updated_since.as_deref().map(search_lower_bound),
            ),
            (
                " AND c.updated_at <= ",
                filters.updated_until.as_deref().map(search_upper_bound),
            ),
            (
                " AND c.cve_id LIKE ",
                filters
                    .cve_id_prefix
                    .as_deref()
                    .map(|value| format!("{}%", value.trim())),
            ),
        ] {
            if let Some(value) = value {
                query.push(condition).push_bind(value);
            }
        }
        if let Some(candidates) = &self.candidates {
            query
                .push(" AND c.id IN (SELECT value FROM json_each(")
                .push_bind(candidates.clone())
                .push("))");
        }
        // Without a narrowing filter, collect the matching IDs of the remaining filters once.
        // They are then compared with index entries before any `cve` row is read.
        let per_cve = self.narrows_per_cve();
        for (source, active, per_cve) in [
            (IdSource::Text, self.text.is_some(), false),
            (IdSource::Kev, self.kev_only, per_cve),
            (IdSource::Cwe, self.cwe_ids.is_some(), per_cve),
            (IdSource::Capec, self.capec_ids.is_some(), per_cve),
            (IdSource::Affected, self.has_affected_filter(), per_cve),
            (
                IdSource::Cvss,
                self.has_cvss_filter(),
                self.probes_cvss_per_cve(fills_page),
            ),
        ] {
            if !active || self.candidate_source == Some(source) {
                continue;
            }
            if per_cve {
                self.push_per_cve_test(source, query);
            } else {
                query.push(" AND c.id IN (");
                self.push_matching_ids(source, query);
                query.push(")");
            }
        }
        if !filters.ssvc.is_empty() {
            query.push(if per_cve {
                " AND EXISTS (SELECT 1 FROM ssvc_assessments AS ssvc WHERE ssvc.cve_id=c.cve_id"
            } else {
                " AND c.cve_id IN (SELECT ssvc.cve_id FROM ssvc_assessments AS ssvc WHERE 1=1"
            });
            if let Some(value) = filters.ssvc.exploitation {
                query
                    .push(" AND ssvc.exploitation=")
                    .push_bind(value.as_str());
            }
            if let Some(value) = filters.ssvc.automatable {
                query
                    .push(" AND ssvc.automatable=")
                    .push_bind(value.as_str());
            }
            if let Some(value) = filters.ssvc.technical_impact {
                query
                    .push(" AND ssvc.technical_impact=")
                    .push_bind(value.as_str());
            }
            query.push(")");
        }
    }

    fn push_per_cve_test(&self, source: IdSource, query: &mut QueryBuilder<Sqlite>) {
        match source {
            // An FTS match cannot be probed per row; it is always collected once.
            IdSource::Text => {
                query.push(" AND c.id IN (");
                self.push_matching_ids(source, query);
            }
            IdSource::Kev => {
                query.push(
                    " AND EXISTS (SELECT 1 FROM kev_entries WHERE kev_entries.cve_id=c.cve_id",
                );
            }
            IdSource::Cwe | IdSource::Capec => {
                query.push(" AND EXISTS (");
                self.push_matching_ids(source, query);
                query.push(" AND cve_cwe.cve_db_id=c.id");
            }
            IdSource::Affected => {
                query.push(" AND EXISTS (");
                self.push_matching_ids(source, query);
                query.push(" AND affected.cve_db_id=c.id");
            }
            IdSource::Cvss => {
                query.push(" AND EXISTS (");
                self.push_matching_ids(source, query);
                query.push(" AND cvss.cve_db_id=c.id");
            }
        }
        query.push(")");
    }
}

/// Encodes `PREFIX-123` identifiers as a JSON number array. An empty list means "no filter",
/// while a list without any valid identifier stays an empty array that matches nothing.
fn encoded_numeric_ids(ids: &[String], prefix: &str) -> Result<Option<String>, sqlx::Error> {
    if ids.is_empty() {
        return Ok(None);
    }
    let numeric = ids
        .iter()
        .filter_map(|value| prefixed_numeric_id(value, prefix))
        .collect::<Vec<_>>();
    serde_json::to_string(&numeric)
        .map(Some)
        .map_err(|error| sqlx::Error::Protocol(format!("failed to encode {prefix} IDs: {error}")))
}
