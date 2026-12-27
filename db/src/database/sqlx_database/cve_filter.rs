//! Shared `WHERE` clause construction for advanced CVE searches and their counts.

use super::*;
use crate::database::timestamps::{search_lower_bound, search_upper_bound};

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
        })
    }

    /// The FTS expression, when the free text contains any searchable token.
    pub(super) fn text(&self) -> Option<&str> {
        self.text.as_deref()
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

    /// Appends ` AND ...` predicates for a statement that aliases `cve` as `c`.
    pub(super) fn push_predicates(self, query: &mut QueryBuilder<Sqlite>) {
        let has_affected = self.has_affected_filter();
        let has_cvss = self.has_cvss_filter();
        // Without a selective text/ID source, collect matching affected IDs once instead of
        // probing the child table for every CVE.
        let affected_candidates =
            self.text.is_none() && self.filters.cve_id_prefix.is_none() && !self.kev_only;
        let filters = self.filters;

        if !self.include_rejected {
            query.push(" AND c.state=0");
        }
        if let Some(value) = filters.published_since {
            query
                .push(" AND c.published_at >= ")
                .push_bind(search_lower_bound(&value));
        }
        if let Some(value) = filters.published_until {
            query
                .push(" AND c.published_at <= ")
                .push_bind(search_upper_bound(&value));
        }
        if let Some(value) = filters.updated_since {
            query
                .push(" AND c.updated_at >= ")
                .push_bind(search_lower_bound(&value));
        }
        if let Some(value) = filters.updated_until {
            query
                .push(" AND c.updated_at <= ")
                .push_bind(search_upper_bound(&value));
        }
        if let Some(value) = filters.cve_id_prefix {
            query
                .push(" AND c.cve_id LIKE ")
                .push_bind(format!("{}%", value.trim()));
        }
        if let Some(value) = self.text {
            query
                .push(" AND c.cve_id IN (SELECT cve_id FROM cve_summary_fts WHERE cve_summary_fts MATCH ")
                .push_bind(value)
                .push(")");
        }
        if let Some(value) = self.cwe_ids {
            query
                .push(" AND EXISTS (SELECT 1 FROM cve_cwe WHERE cve_cwe.cve_db_id=c.id AND cve_cwe.cwe_id IN (SELECT value FROM json_each(")
                .push_bind(value)
                .push(")))");
        }
        if let Some(value) = self.capec_ids {
            query
                .push(" AND EXISTS (SELECT 1 FROM cve_cwe JOIN capec_cwe ON capec_cwe.cwe_id=cve_cwe.cwe_id WHERE cve_cwe.cve_db_id=c.id AND capec_cwe.capec_id IN (SELECT value FROM json_each(")
                .push_bind(value)
                .push(")))");
        }
        if self.kev_only {
            query.push(" AND EXISTS (SELECT 1 FROM kev_entries WHERE kev_entries.cve_id=c.cve_id)");
        }
        if !filters.ssvc.is_empty() {
            query.push(
                " AND EXISTS (SELECT 1 FROM ssvc_assessments AS ssvc WHERE ssvc.cve_id=c.cve_id",
            );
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
        if has_affected {
            query.push(if affected_candidates {
                " AND c.id IN (SELECT affected.cve_db_id FROM cve_affected AS affected WHERE 1=1"
            } else {
                " AND EXISTS (SELECT 1 FROM cve_affected AS affected WHERE affected.cve_db_id=c.id"
            });
            if let Some(value) = filters.vendor_like {
                query.push(" AND affected.vendor LIKE ").push_bind(value);
            }
            if let Some(value) = filters.product_like {
                query.push(" AND affected.product LIKE ").push_bind(value);
            }
            if let Some(value) = filters.vendor_exact {
                query.push(" AND affected.vendor=").push_bind(value);
            }
            if let Some(value) = filters.product_exact {
                query.push(" AND affected.product=").push_bind(value);
            }
            query.push(")");
        }
        if has_cvss {
            query.push(" AND EXISTS (SELECT 1 FROM cve_cvss AS cvss WHERE cvss.cve_db_id=c.id");
            if let Some(value) = filters.cvss.min_score {
                query.push(" AND cvss.base_score >= ").push_bind(value);
            }
            if let Some(value) = filters.cvss.max_score {
                query.push(" AND cvss.base_score <= ").push_bind(value);
            }
            if let Some(value) = filters.cvss.severity {
                query
                    .push(" AND lower(cvss.base_severity)=lower(")
                    .push_bind(value)
                    .push(")");
            }
            if let Some(value) = filters.cvss.version {
                query.push(" AND cvss.version=").push_bind(value);
            }
            query.push(")");
        }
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
