//! Shared SQL for OSV summary searches. Every statement aliases `osv_advisories` as `advisory`.

use super::*;

/// Columns decoded by [`SqlxOsvSummary`].
pub(in crate::database) const OSV_SUMMARY_COLUMNS: &str = "advisory.osv_id, advisory.published_at, COALESCE(advisory.modified_at, '') AS modified_at, advisory.summary, advisory.details, advisory.withdrawn_at, (SELECT group_concat(COALESCE(package.ecosystem, '') || ':' || COALESCE(package.package_name, ''), ', ') FROM osv_affected_packages AS package WHERE package.osv_id=advisory.osv_id) AS package_summary";

/// `ORDER BY` terms for the relation-rank orders of statements without a relevance score.
pub(in crate::database) const OSV_UNRANKED_ORDER: [&str; 2] = [
    "advisory.published_at ASC, advisory.osv_id ASC",
    "advisory.published_at DESC, advisory.osv_id DESC",
];

/// Appends the ordering and page. `relation_rank` holds the ascending and descending terms that
/// express relevance in this statement.
pub(in crate::database) fn push_osv_page(
    query: &mut QueryBuilder<Sqlite>,
    sort_order: CveSummarySortOrder,
    relation_rank: [&'static str; 2],
    limit: i64,
    offset: i64,
) {
    let order_by = match sort_order {
        CveSummarySortOrder::PublishedAsc => {
            "advisory.published_at IS NULL ASC, advisory.published_at ASC, advisory.osv_id ASC"
        }
        CveSummarySortOrder::PublishedDesc => {
            "advisory.published_at IS NULL ASC, advisory.published_at DESC, advisory.osv_id DESC"
        }
        CveSummarySortOrder::UpdatedAsc => "advisory.modified_at ASC, advisory.osv_id ASC",
        CveSummarySortOrder::UpdatedDesc => "advisory.modified_at DESC, advisory.osv_id DESC",
        CveSummarySortOrder::CveIdAsc | CveSummarySortOrder::ScoreAsc => "advisory.osv_id ASC",
        CveSummarySortOrder::CveIdDesc | CveSummarySortOrder::ScoreDesc => "advisory.osv_id DESC",
        CveSummarySortOrder::RelationRankAsc => relation_rank[0],
        CveSummarySortOrder::RelationRankDesc => relation_rank[1],
    };
    query
        .push(" ORDER BY ")
        .push(order_by)
        .push(" LIMIT ")
        .push_bind(limit)
        .push(" OFFSET ")
        .push_bind(offset);
}

#[derive(Clone, Copy)]
pub(in crate::database) enum OsvPackageFilter<'a> {
    Any,
    Exact(&'a str),
    Contains(&'a str),
}

#[derive(Clone, Copy)]
pub(in crate::database) struct OsvScopedFilters<'a> {
    pub(in crate::database) query: Option<&'a str>,
    pub(in crate::database) families: &'a [String],
    pub(in crate::database) ecosystems: Option<&'a [String]>,
    pub(in crate::database) package: OsvPackageFilter<'a>,
}

impl OsvScopedFilters<'_> {
    /// Whether no filter was supplied, so a scan of the advisory table alone is sufficient.
    pub(in crate::database) fn is_unfiltered(&self) -> bool {
        self.query.is_none()
            && self.families.is_empty()
            && self.ecosystems.is_none_or(<[String]>::is_empty)
            && matches!(self.package, OsvPackageFilter::Any)
    }

    /// Builds `SELECT {projection}` with every filter applied.
    ///
    /// The page query and the count query must select exactly the same advisories, so both use
    /// this statement. Advisories join their packages, so projections must deduplicate them.
    pub(in crate::database) fn select(
        &self,
        projection: &str,
    ) -> Result<QueryBuilder<Sqlite>, sqlx::Error> {
        let (package_name, package_like) = match self.package {
            OsvPackageFilter::Any => (None, None),
            OsvPackageFilter::Exact(value) => (Some(value.to_owned()), None),
            OsvPackageFilter::Contains(value) => (None, Some(format!("%{value}%"))),
        };
        let terms = self
            .query
            .map(crate::database::search::fts_tokens)
            .unwrap_or_default()
            .into_iter()
            .map(|term| format!("%{term}%"))
            .collect::<Vec<_>>();
        let ecosystems = self.ecosystems.unwrap_or_default();

        let mut query = QueryBuilder::new("WITH input(package_name, package_like) AS (VALUES (");
        query
            .push_bind(package_name.clone())
            .push(", ")
            .push_bind(package_like.clone())
            .push(")) SELECT ")
            .push(projection)
            .push(" FROM input CROSS JOIN osv_advisories AS advisory LEFT JOIN osv_affected_packages AS affected ON affected.osv_id=advisory.osv_id WHERE 1=1");
        if !terms.is_empty() {
            query
                .push(" AND NOT EXISTS(SELECT 1 FROM json_each(")
                .push_bind(json_array(&terms)?)
                .push(") AS term WHERE NOT (advisory.osv_id LIKE term.value OR COALESCE(advisory.summary, '') LIKE term.value OR COALESCE(advisory.details, '') LIKE term.value OR EXISTS(SELECT 1 FROM osv_affected_packages AS text_package WHERE text_package.osv_id=advisory.osv_id AND (COALESCE(text_package.ecosystem, '') LIKE term.value OR COALESCE(text_package.package_name, '') LIKE term.value OR COALESCE(text_package.purl, '') LIKE term.value))))");
        }
        if !self.families.is_empty() {
            query
                .push(" AND EXISTS(SELECT 1 FROM json_each(")
                .push_bind(json_array(self.families)?)
                .push(") AS family WHERE advisory.osv_id LIKE family.value || '-%')");
        }
        if !ecosystems.is_empty() {
            query
                .push(" AND affected.ecosystem IN (SELECT value FROM json_each(")
                .push_bind(json_array(ecosystems)?)
                .push("))");
        }
        if package_name.is_some() {
            query
                .push(" AND ")
                .push(sql_normalized_package_name(
                    "affected.package_name",
                    "affected.ecosystem",
                ))
                .push("=")
                .push(sql_normalized_package_name(
                    "input.package_name",
                    "affected.ecosystem",
                ))
                .push(" COLLATE BINARY");
        }
        if package_like.is_some() {
            query.push(" AND (affected.package_name LIKE input.package_like OR affected.purl LIKE input.package_like)");
        }
        Ok(query)
    }
}

fn json_array(values: &[String]) -> Result<String, sqlx::Error> {
    serde_json::to_string(values)
        .map_err(|error| sqlx::Error::Protocol(format!("failed to encode OSV filter: {error}")))
}
