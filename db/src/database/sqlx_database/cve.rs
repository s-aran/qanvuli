use super::cve_filter::{CveDriver, PreparedCveFilters};
use super::osv_query::OSV_SUMMARY_COLUMNS;
use super::ssvc::replace_ssvc_for_cves;
use super::*;
use crate::database::timestamps::search_lower_bound;
use qanvuli_models::ssvc::assessments_from_cve;

impl SqlxDatabase {
    pub async fn find_cve_summary_with_detail_with_state_scope(
        &self,
        cve_id: &str,
        state_scope: CveStateScope,
    ) -> Result<Option<CveSummaryWithDetail>, sqlx::Error> {
        let row = self.cve_summary_with_detail(cve_id).await?;
        Ok(row
            .filter(|row| state_scope == CveStateScope::IncludeRejected || row.summary.state == 0)
            .map(CveSummaryWithDetail::from))
    }

    /// Finds a CVE by its public identifier.
    pub async fn find_cve_summary(
        &self,
        cve_id: &str,
    ) -> Result<Option<SqlxCveSummary>, sqlx::Error> {
        let cve_id = cve_id.to_owned();
        self.writer.with_connection(|connection| Box::pin(async move {
            sqlx::query_as("SELECT cve_id, state, published_at, updated_at, title, description_en FROM cve WHERE cve_id=?")
                .bind(cve_id).fetch_optional(connection).await
        })).await
    }

    /// Returns the original provider JSON for a CVE.
    pub async fn cve_raw_json(&self, cve_id: &str) -> Result<Option<String>, sqlx::Error> {
        let cve_id = cve_id.to_owned();
        self.writer
            .with_connection(|connection| {
                Box::pin(async move {
                    sqlx::query_scalar("SELECT raw_json FROM cve WHERE cve_id=?")
                        .bind(cve_id)
                        .fetch_optional(connection)
                        .await
                })
            })
            .await
    }

    /// Searches CVE identifiers by prefix.
    pub async fn search_cves_by_id_prefix(
        &self,
        prefix: &str,
        include_rejected: bool,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<SqlxCveSummary>, sqlx::Error> {
        let prefix = format!("{}%", prefix.trim());
        self.writer.with_connection(|connection| Box::pin(async move {
            sqlx::query_as("SELECT cve_id, state, published_at, updated_at, title, description_en FROM cve WHERE cve_id LIKE ? AND (? OR state=0) ORDER BY cve_id LIMIT ? OFFSET ?")
                .bind(prefix).bind(include_rejected).bind(limit.max(1)).bind(offset.max(0)).fetch_all(connection).await
        })).await
    }

    /// Searches the stable external-content CVE FTS index and returns public identifiers.
    pub async fn search_cves(
        &self,
        query: &str,
        include_rejected: bool,
        limit: i64,
    ) -> Result<Vec<SqlxCveSummary>, sqlx::Error> {
        let Some(query) = fts_query(query) else {
            return Ok(Vec::new());
        };
        self.search_cves_by_relevance(query, CveDriver::Updated, include_rejected, limit, 0)
            .await
    }

    /// Searches the CVE FTS index, listing newer publications first among equally relevant CVEs.
    pub(crate) async fn search_cves_free_text(
        &self,
        query: &str,
        include_rejected: bool,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<SqlxCveSummary>, sqlx::Error> {
        let Some(query) = fts_query(query) else {
            return Ok(Vec::new());
        };
        self.search_cves_by_relevance(query, CveDriver::Published, include_rejected, limit, offset)
            .await
    }

    /// Searches only the normalized CVE reference projection, not title or description text.
    pub async fn search_cves_by_reference_text(
        &self,
        query: &str,
        include_rejected: bool,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<SqlxCveSummary>, sqlx::Error> {
        let Some(query) = fts_query(query) else {
            return Ok(Vec::new());
        };
        let query = format!("reference_text : ({query})");
        self.search_cves_by_relevance(query, CveDriver::Updated, include_rejected, limit, offset)
            .await
    }

    async fn search_cves_by_relevance(
        &self,
        fts_query: String,
        tie_order: CveDriver,
        include_rejected: bool,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<SqlxCveSummary>, sqlx::Error> {
        self.writer
            .with_connection(|connection| {
                Box::pin(async move {
                    let mut hits = start_ranked_page(&mut *connection, tie_order).await?;
                    hits.push("SELECT rowid AS id, bm25(cve_summary_fts) AS rank FROM cve_summary_fts WHERE cve_summary_fts MATCH ")
                        .push_bind(fts_query)
                        .push(" LIMIT -1");
                    let ties = if tie_order == CveDriver::Published {
                        "c.published_at DESC, c.cve_id"
                    } else {
                        "c.updated_at DESC, c.id"
                    };
                    push_ranked_page_end(&mut hits, ties, include_rejected, limit, offset);
                    hits.build_query_as().fetch_all(connection).await
                })
            })
            .await
    }

    /// Lists recent CVEs using canonical UTC timestamps.
    pub async fn recent_cves(
        &self,
        include_rejected: bool,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<SqlxCveSummary>, sqlx::Error> {
        self.writer.with_connection(|connection| Box::pin(async move {
            sqlx::query_as("SELECT cve_id, state, published_at, updated_at, title, description_en FROM cve WHERE (? OR state=0) ORDER BY updated_at DESC, cve_id DESC LIMIT ? OFFSET ?")
                .bind(include_rejected).bind(limit.max(1)).bind(offset.max(0)).fetch_all(connection).await
        })).await
    }

    /// Searches CVEs by CWE IDs using a bound JSON array, not dynamically generated SQL.
    pub async fn search_cves_by_cwes(
        &self,
        cwe_ids: &[String],
        include_rejected: bool,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<SqlxCveSummary>, sqlx::Error> {
        let ids = cwe_ids
            .iter()
            .filter_map(|id| {
                id.trim()
                    .strip_prefix("CWE-")
                    .unwrap_or(id.trim())
                    .parse::<i64>()
                    .ok()
            })
            .collect::<Vec<_>>();
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let ids = serde_json::to_string(&ids)
            .map_err(|error| sqlx::Error::Protocol(format!("failed to encode CWE IDs: {error}")))?;
        self.writer.with_connection(|connection| Box::pin(async move {
            // The update index already yields this order, so the walk stops once the page is full
            // and reads only `cve` rows whose ID belongs to a matching CWE.
            sqlx::query_as("SELECT c.cve_id, c.state, c.published_at, c.updated_at, c.title, c.description_en FROM cve AS c INDEXED BY idx_cve_updated_at_cve_id WHERE c.id IN (SELECT cve_db_id FROM cve_cwe WHERE cwe_id IN (SELECT value FROM json_each(?))) AND (? OR c.state=0) ORDER BY c.updated_at DESC, c.cve_id DESC LIMIT ? OFFSET ?")
                .bind(ids).bind(include_rejected).bind(limit.max(1)).bind(offset.max(0)).fetch_all(connection).await
        })).await
    }

    /// Searches the normalized CWE catalog by numeric ID or description text.
    pub async fn search_cwes(
        &self,
        query: Option<&str>,
        limit: i64,
    ) -> Result<Vec<SqlxCwe>, sqlx::Error> {
        let query = query.map(str::trim).filter(|query| !query.is_empty());
        let id = query.and_then(|query| {
            query
                .trim_start_matches("CWE-")
                .trim_start_matches("CWE")
                .parse::<i64>()
                .ok()
        });
        let text = if id.is_none() {
            query.map(|query| format!("%{query}%"))
        } else {
            None
        };
        self.writer.with_connection(|connection| Box::pin(async move {
            sqlx::query_as("SELECT id, description FROM cwe WHERE (? IS NULL OR id=?) AND (? IS NULL OR description LIKE ?) ORDER BY id LIMIT ?")
                .bind(id).bind(id).bind(&text).bind(&text).bind(limit.max(1)).fetch_all(connection).await
        })).await
    }

    /// Looks up a CWE by its external numeric identifier.
    pub async fn find_cwe(&self, id: i64) -> Result<Option<SqlxCwe>, sqlx::Error> {
        self.writer
            .with_connection(|connection| {
                Box::pin(async move {
                    sqlx::query_as("SELECT id, description FROM cwe WHERE id=?")
                        .bind(id)
                        .fetch_optional(connection)
                        .await
                })
            })
            .await
    }

    /// Searches normalized affected vendor/product/package fields with bound LIKE predicates.
    #[allow(clippy::too_many_arguments)]
    pub async fn search_cves_by_affected(
        &self,
        vendor: Option<String>,
        product: Option<String>,
        exact: bool,
        exclude_wordpress_collection: bool,
        include_rejected: bool,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<SqlxCveSummary>, sqlx::Error> {
        let vendor = vendor.map(|value| if exact { value } else { format!("%{value}%") });
        let product_rank = product.clone();
        let product = product.map(|value| if exact { value } else { format!("%{value}%") });
        let product_fts = product_rank
            .as_deref()
            .and_then(fts_query)
            .map(|query| format!("product_text : ({query})"));
        self.writer.with_connection(|connection| Box::pin(async move {
            // Without the optional name index, matching names means reading every affected row.
            // Exact and word-boundary product matches always sort ahead of plain substring
            // matches, so the affected FTS projection can still produce the page when it contains
            // enough high-rank matches.
            if let Some(product_fts) = product_fts
                && !has_index(&mut *connection, AFFECTED_NAMES_INDEX).await?
            {
                let fast: Vec<SqlxCveSummary> = sqlx::query_as("SELECT c.cve_id, c.state, c.published_at, c.updated_at, c.title, c.description_en FROM cve_affected_summary_fts AS fts CROSS JOIN cve AS c ON c.id=fts.rowid JOIN cve_affected AS affected ON affected.cve_db_id=c.id WHERE cve_affected_summary_fts MATCH ? AND (? OR c.state=0) AND (? OR COALESCE(affected.collection_url, '') NOT LIKE '%wordpress.org%') AND (? IS NULL OR CASE WHEN ? THEN affected.vendor=? ELSE affected.vendor LIKE ? END) AND (? IS NULL OR CASE WHEN ? THEN (affected.product=? OR affected.package_name=?) ELSE (affected.product LIKE ? OR affected.package_name LIKE ?) END) GROUP BY c.id HAVING MIN(CASE WHEN ? IS NULL THEN 0 WHEN affected.product=? OR affected.package_name=? THEN 0 WHEN affected.product LIKE ? || ' %' OR affected.product LIKE '% ' || ? OR affected.product LIKE ? || '-%' OR affected.product LIKE '%-' || ? OR affected.package_name LIKE ? || ' %' OR affected.package_name LIKE '% ' || ? OR affected.package_name LIKE ? || '-%' OR affected.package_name LIKE '%-' || ? THEN 1 ELSE 2 END) < 2 ORDER BY MIN(CASE WHEN ? IS NULL THEN 0 WHEN affected.product=? OR affected.package_name=? THEN 0 WHEN affected.product LIKE ? || ' %' OR affected.product LIKE '% ' || ? OR affected.product LIKE ? || '-%' OR affected.product LIKE '%-' || ? OR affected.package_name LIKE ? || ' %' OR affected.package_name LIKE '% ' || ? OR affected.package_name LIKE ? || '-%' OR affected.package_name LIKE '%-' || ? THEN 1 ELSE 2 END), c.updated_at DESC, c.cve_id DESC LIMIT ? OFFSET ?")
                    .bind(product_fts)
                    .bind(include_rejected)
                    .bind(!exclude_wordpress_collection)
                    .bind(&vendor).bind(exact).bind(&vendor).bind(&vendor)
                    .bind(&product).bind(exact).bind(&product).bind(&product).bind(&product).bind(&product)
                    .bind(&product_rank).bind(&product_rank).bind(&product_rank)
                    .bind(&product_rank).bind(&product_rank).bind(&product_rank).bind(&product_rank).bind(&product_rank).bind(&product_rank).bind(&product_rank).bind(&product_rank)
                    .bind(&product_rank).bind(&product_rank).bind(&product_rank)
                    .bind(&product_rank).bind(&product_rank).bind(&product_rank).bind(&product_rank).bind(&product_rank).bind(&product_rank).bind(&product_rank).bind(&product_rank)
                    .bind(limit.max(1)).bind(offset.max(0)).fetch_all(&mut *connection).await?;
                if fast.len() >= limit.max(1) as usize {
                    return Ok(fast);
                }
            }
            let mut query = start_ranked_page(&mut *connection, CveDriver::Updated).await?;
            query.push("SELECT affected.cve_db_id AS id, MIN(");
            push_product_rank(&mut query, product_rank.as_deref());
            query.push(") AS rank");
            let names = optional_index_hint(&mut *connection, AFFECTED_NAMES_INDEX).await?;
            push_affected_source(&mut query, names, vendor.as_deref(), exact, exclude_wordpress_collection);
            if let Some(product) = &product {
                let operator = if exact { "=" } else { " LIKE " };
                query
                    .push(format!(" AND (affected.product{operator}"))
                    .push_bind(product.clone())
                    .push(format!(" OR affected.package_name{operator}"))
                    .push_bind(product.clone())
                    .push(")");
            }
            query.push(GROUP_AFFECTED_BY_CVE);
            push_ranked_page_end(&mut query, NEWEST_UPDATE_FIRST, include_rejected, limit, offset);
            query.build_query_as().fetch_all(connection).await
        })).await
    }

    /// Searches an exact product/package identity using the CVE component key, which ignores
    /// case and the common `-`, `_`, `.`, and whitespace separators.
    #[allow(clippy::too_many_arguments)]
    pub async fn search_cves_by_affected_product_key(
        &self,
        vendor: Option<String>,
        vendor_exact: bool,
        product: String,
        exclude_wordpress_collection: bool,
        include_rejected: bool,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<SqlxCveSummary>, sqlx::Error> {
        let vendor = vendor.map(|value| {
            if vendor_exact {
                value
            } else {
                format!("%{value}%")
            }
        });
        let product_key = normalize_cve_component_name(&product);
        self.writer
            .with_connection(|connection| {
                Box::pin(async move {
                    let mut query = start_ranked_page(&mut *connection, CveDriver::Updated).await?;
                    query.push("SELECT affected.cve_db_id AS id, 0 AS rank");
                    let names = optional_index_hint(&mut *connection, AFFECTED_NAMES_INDEX).await?;
                    push_affected_source(
                        &mut query,
                        names,
                        vendor.as_deref(),
                        vendor_exact,
                        exclude_wordpress_collection,
                    );
                    query
                        .push(" AND (")
                        .push(sql_normalized_cve_component_name("affected.product"))
                        .push("=")
                        .push_bind(product_key.clone())
                        .push(" OR ")
                        .push(sql_normalized_cve_component_name("affected.package_name"))
                        .push("=")
                        .push_bind(product_key)
                        .push(")")
                        .push(GROUP_AFFECTED_BY_CVE);
                    push_ranked_page_end(
                        &mut query,
                        NEWEST_UPDATE_FIRST,
                        include_rejected,
                        limit,
                        offset,
                    );
                    query.build_query_as().fetch_all(connection).await
                })
            })
            .await
    }

    /// Counts CVEs whose affected vendor and product or package contain the given text.
    pub(crate) async fn count_cves_by_affected(
        &self,
        vendor_like: Option<String>,
        product_like: Option<String>,
        include_rejected: bool,
    ) -> Result<u64, sqlx::Error> {
        self.writer
            .with_connection(|connection| {
                Box::pin(async move {
                    let mut query = QueryBuilder::<Sqlite>::new(
                        "SELECT COUNT(*) FROM (SELECT affected.cve_db_id AS id",
                    );
                    let names = optional_index_hint(&mut *connection, AFFECTED_NAMES_INDEX).await?;
                    push_affected_source(&mut query, names, vendor_like.as_deref(), false, false);
                    if let Some(product) = product_like {
                        query
                            .push(" AND (affected.product LIKE ")
                            .push_bind(product.clone())
                            .push(" OR affected.package_name LIKE ")
                            .push_bind(product)
                            .push(")");
                    }
                    query.push(GROUP_AFFECTED_BY_CVE).push(") AS hit");
                    if !include_rejected {
                        query.push(if has_index(&mut *connection, "idx_cve_rejected").await? {
                            " WHERE hit.id NOT IN (SELECT id FROM cve INDEXED BY idx_cve_rejected WHERE state<>0)"
                        } else {
                            " CROSS JOIN cve AS c ON c.id=hit.id WHERE c.state=0"
                        });
                    }
                    let count: i64 = query.build_query_scalar().fetch_one(connection).await?;
                    Ok(count.max(0) as u64)
                })
            })
            .await
    }

    /// Searches normalized CVSS fields with optional score, severity, and version filters.
    pub async fn search_cves_by_cvss(
        &self,
        options: SqlxCvssSearch,
        include_rejected: bool,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<SqlxCveSummary>, sqlx::Error> {
        self.writer
            .with_connection(|connection| {
                Box::pin(async move {
                    let mut query = start_ranked_page(&mut *connection, CveDriver::Updated).await?;
                    query
                        .push("SELECT cvss.cve_db_id AS id, -MAX(cvss.base_score) AS rank FROM cve_cvss AS cvss")
                        .push(optional_index_hint(&mut *connection, "idx_cve_cvss_scores").await?)
                        .push(" WHERE 1=1");
                    for (condition, score) in [
                        (" AND cvss.base_score >= ", options.min_score),
                        (" AND cvss.base_score <= ", options.max_score),
                    ] {
                        if let Some(score) = score {
                            query.push(condition).push_bind(score);
                        }
                    }
                    if let Some(severity) = options.severity {
                        query
                            .push(" AND UPPER(cvss.base_severity)=UPPER(")
                            .push_bind(severity)
                            .push(")");
                    }
                    if let Some(version) = options.version {
                        query.push(" AND cvss.version=").push_bind(version);
                    }
                    query.push(" GROUP BY cvss.cve_db_id");
                    push_ranked_page_end(&mut query, NEWEST_UPDATE_FIRST, include_rejected, limit, offset);
                    query.build_query_as().fetch_all(connection).await
                })
            })
            .await
    }

    /// Searches canonical UTC published/updated timestamps.
    pub async fn search_cves_by_dates(
        &self,
        published_since: Option<String>,
        updated_since: Option<String>,
        include_rejected: bool,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<SqlxCveSummary>, sqlx::Error> {
        let published_since = published_since.as_deref().map(search_lower_bound);
        let updated_since = updated_since.as_deref().map(search_lower_bound);
        self.writer.with_connection(|connection| Box::pin(async move {
            sqlx::query_as("SELECT cve_id, state, published_at, updated_at, title, description_en FROM cve WHERE (? OR state=0) AND (? IS NULL OR published_at >= ?) AND (? IS NULL OR updated_at >= ?) ORDER BY updated_at DESC, cve_id DESC LIMIT ? OFFSET ?")
                .bind(include_rejected)
                .bind(&published_since).bind(&published_since)
                .bind(&updated_since).bind(&updated_since)
                .bind(limit.max(1)).bind(offset.max(0)).fetch_all(connection).await
        })).await
    }

    /// Runs a combined normalized search in one query while preserving AND semantics between
    /// supplied filters.
    pub async fn search_cves_advanced(
        &self,
        filters: SqlxCveSearch,
        include_rejected: bool,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<SqlxCveSummary>, sqlx::Error> {
        self.search_cves_advanced_with_kev(filters, include_rejected, false, limit, offset)
            .await
    }

    pub(crate) async fn search_cves_advanced_with_kev(
        &self,
        filters: SqlxCveSearch,
        include_rejected: bool,
        kev_only: bool,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<SqlxCveSummary>, sqlx::Error> {
        let mut filters = PreparedCveFilters::new(filters, include_rejected, kev_only)?;
        self.writer
            .with_connection(|connection| {
                Box::pin(async move {
                    filters.find_candidates(connection).await?;
                    cve_page_query(&filters, limit.max(1), offset.max(0))
                        .build_query_as()
                        .fetch_all(connection)
                        .await
                })
            })
            .await
    }

    pub(crate) async fn count_cves_advanced_with_kev(
        &self,
        filters: SqlxCveSearch,
        include_rejected: bool,
        kev_only: bool,
    ) -> Result<u64, sqlx::Error> {
        let mut filters = PreparedCveFilters::new(filters, include_rejected, kev_only)?;
        self.writer
            .with_connection(|connection| {
                Box::pin(async move {
                    filters.find_candidates(connection).await?;
                    // Optional: databases built before this index existed remain valid.
                    let has_rejected_index =
                        has_index(&mut *connection, "idx_cve_rejected").await?;
                    let count: i64 = cve_count_query(&filters, has_rejected_index)
                        .build_query_scalar()
                        .fetch_one(connection)
                        .await?;
                    Ok(count.max(0) as u64)
                })
            })
            .await
    }

    /// Loads a page from an explicit CVE identifier set using the same ordering as searches.
    pub(crate) async fn cves_by_ids_sorted(
        &self,
        ids: &[String],
        scope: CveStateScope,
        sort_order: CveSummarySortOrder,
        limit: u64,
        offset: u64,
    ) -> Result<Vec<SqlxCveSummary>, sqlx::Error> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let ids_json =
            serde_json::to_string(ids).map_err(|error| sqlx::Error::Protocol(error.to_string()))?;
        let include_rejected = matches!(scope, CveStateScope::IncludeRejected);
        self.writer.with_connection(|connection| Box::pin(async move {
            let mut query = QueryBuilder::<Sqlite>::new(
                "SELECT c.cve_id, c.state, c.published_at, c.updated_at, c.title, c.description_en FROM json_each(",
            );
            query.push_bind(ids_json).push(") AS requested JOIN cve AS c ON c.cve_id=requested.value WHERE ")
                .push_bind(include_rejected).push(" OR c.state=0");
            match sort_order {
                CveSummarySortOrder::PublishedAsc => query.push(" ORDER BY c.published_at ASC, ").push(CVE_ID_ASC_KEYS),
                CveSummarySortOrder::PublishedDesc => query.push(" ORDER BY c.published_at DESC, ").push(CVE_ID_DESC_KEYS),
                CveSummarySortOrder::UpdatedAsc => query.push(" ORDER BY c.updated_at ASC, ").push(CVE_ID_ASC_KEYS),
                CveSummarySortOrder::UpdatedDesc => query.push(" ORDER BY c.updated_at DESC, ").push(CVE_ID_DESC_KEYS),
                CveSummarySortOrder::CveIdAsc => query.push(" ORDER BY ").push(CVE_ID_ASC_KEYS),
                CveSummarySortOrder::CveIdDesc => query.push(" ORDER BY ").push(CVE_ID_DESC_KEYS),
                CveSummarySortOrder::RelationRankAsc => query.push(" ORDER BY CAST(requested.key AS INTEGER) ASC"),
                CveSummarySortOrder::RelationRankDesc => query.push(" ORDER BY CAST(requested.key AS INTEGER) DESC"),
                CveSummarySortOrder::ScoreAsc => query.push(" ORDER BY (SELECT MAX(base_score) FROM cve_cvss WHERE cve_db_id=c.id) IS NULL ASC, (SELECT MAX(base_score) FROM cve_cvss WHERE cve_db_id=c.id) ASC, ").push(CVE_ID_ASC_KEYS),
                CveSummarySortOrder::ScoreDesc => query.push(" ORDER BY (SELECT MAX(base_score) FROM cve_cvss WHERE cve_db_id=c.id) IS NULL ASC, (SELECT MAX(base_score) FROM cve_cvss WHERE cve_db_id=c.id) DESC, ").push(CVE_ID_DESC_KEYS),
            };
            query.push(" LIMIT ").push_bind(limit.max(1) as i64).push(" OFFSET ").push_bind(offset as i64);
            query.build_query_as().fetch_all(connection).await
        })).await
    }

    /// Loads the full normalized detail of one CVE.
    pub async fn cve_detail(&self, cve_id: &str) -> Result<Option<SqlxCveDetail>, sqlx::Error> {
        Ok(self
            .cve_details(&[cve_id.to_owned()])
            .await?
            .pop()
            .flatten())
    }

    pub async fn cve_summary_with_detail(
        &self,
        cve_id: &str,
    ) -> Result<Option<SqlxCveSummaryWithDetail>, sqlx::Error> {
        let Some(summary) = self.find_cve_summary(cve_id).await? else {
            return Ok(None);
        };
        let detail = self
            .cve_detail(cve_id)
            .await?
            .expect("summary and detail share the CVE parent row");
        Ok(Some(SqlxCveSummaryWithDetail { summary, detail }))
    }

    /// Loads normalized details in a fixed number of set-based queries and restores caller order.
    pub async fn cve_details(
        &self,
        cve_ids: &[String],
    ) -> Result<Vec<Option<SqlxCveDetail>>, sqlx::Error> {
        if cve_ids.is_empty() {
            return Ok(Vec::new());
        }
        let requested = cve_ids.to_vec();
        let requested_json = serde_json::to_string(&requested)
            .map_err(|error| sqlx::Error::Protocol(format!("failed to encode CVE IDs: {error}")))?;
        self.writer.with_connection(|connection| Box::pin(async move {
            let parents: Vec<(i64, String, String)> = sqlx::query_as(
                "SELECT id, cve_id, raw_json FROM cve WHERE cve_id IN (SELECT value FROM json_each(?))",
            ).bind(&requested_json).fetch_all(&mut *connection).await?;
            let parent_ids = parents.iter().map(|(id, _, _)| *id).collect::<Vec<_>>();
            let parent_ids_json = serde_json::to_string(&parent_ids)
                .map_err(|error| sqlx::Error::Protocol(format!("failed to encode CVE row IDs: {error}")))?;
            let mut details = BTreeMap::<i64, SqlxCveDetail>::new();
            let mut ids_by_cve = BTreeMap::<String, i64>::new();
            let mut affected_descriptions_by_id = BTreeMap::<i64, Vec<Option<String>>>::new();
            for (id, cve_id, raw_json) in parents {
                let references = serde_json::from_str::<Value>(&raw_json)
                    .map(|value| cve_references(value.pointer("/containers/cna"), value.pointer("/containers/adp")))
                    .unwrap_or_default();
                details.insert(id, SqlxCveDetail { references, ..SqlxCveDetail::default() });
                affected_descriptions_by_id.insert(id, cve_affected_descriptions(&raw_json));
                ids_by_cve.insert(cve_id, id);
            }

            let cvss_rows: Vec<BatchedCvssRow> =
                sqlx::query_as("SELECT cve_db_id, version, base_score, base_severity, vector_string, source FROM cve_cvss WHERE cve_db_id IN (SELECT value FROM json_each(?)) ORDER BY id")
                    .bind(&parent_ids_json).fetch_all(&mut *connection).await?;
            for (id, version, base_score, base_severity, vector_string, source) in cvss_rows {
                if let Some(detail) = details.get_mut(&id) {
                    detail.cvss.push(SqlxCvss { version, base_score, base_severity, vector_string, source });
                }
            }
            let cwe_rows: Vec<(i64, i64, Option<String>)> = sqlx::query_as(
                "SELECT link.cve_db_id, cwe.id, cwe.description FROM cve_cwe link JOIN cwe ON cwe.id=link.cwe_id WHERE link.cve_db_id IN (SELECT value FROM json_each(?)) ORDER BY cwe.id",
            ).bind(&parent_ids_json).fetch_all(&mut *connection).await?;
            for (id, cwe_id, description) in cwe_rows {
                if let Some(detail) = details.get_mut(&id) {
                    detail.cwes.push(SqlxCwe { id: cwe_id, description });
                }
            }
            let affected_rows: Vec<BatchedAffectedRow> =
                sqlx::query_as("SELECT cve_db_id, vendor, product, package_name, raw_json FROM cve_affected WHERE cve_db_id IN (SELECT value FROM json_each(?)) ORDER BY id")
                    .bind(&parent_ids_json).fetch_all(&mut *connection).await?;
            let mut affected_indexes = BTreeMap::<i64, usize>::new();
            for (id, vendor, product, package_name, raw_json) in affected_rows {
                let versions = cve_stored_versions(&raw_json)
                    .unwrap_or_default().into_iter()
                    .map(|version| SqlxAffectedVersion {
                        version: version.version,
                        status: version.status,
                        version_type: version.version_type,
                        less_than: version.less_than,
                        less_than_or_equal: version.less_than_or_equal,
                    })
                    .collect();
                if let Some(detail) = details.get_mut(&id) {
                    let affected_index = affected_indexes.entry(id).or_default();
                    let description = affected_descriptions_by_id
                        .get(&id)
                        .and_then(|descriptions| descriptions.get(*affected_index))
                        .cloned()
                        .flatten();
                    *affected_index += 1;
                    detail.affected.push(SqlxAffected { vendor, product, package_name, description, versions });
                }
            }
            let epss_rows: Vec<BatchedEpssRow> = sqlx::query_as(
                "SELECT cve_id, epss, percentile, score_date, model_version FROM epss_current WHERE cve_id IN (SELECT value FROM json_each(?))",
            ).bind(&requested_json).fetch_all(&mut *connection).await?;
            for (cve_id, epss, percentile, score_date, model_version) in epss_rows {
                if let Some(id) = ids_by_cve.get(&cve_id) {
                    details.get_mut(id).expect("known parent").epss = Some(SqlxEpss { epss, percentile, score_date, model_version });
                }
            }
            let kev_rows: Vec<BatchedKevRow> = sqlx::query_as(
                "SELECT cve_id, vendor_project, product, vulnerability_name, COALESCE(date_added, ''), due_date FROM kev_entries WHERE cve_id IN (SELECT value FROM json_each(?))",
            ).bind(&requested_json).fetch_all(&mut *connection).await?;
            for (cve_id, vendor_project, product, vulnerability_name, date_added, due_date) in kev_rows {
                if let Some(id) = ids_by_cve.get(&cve_id) {
                    details.get_mut(id).expect("known parent").kev = Some(SqlxKev { vendor_project, product, vulnerability_name, date_added, due_date });
                }
            }
            let ssvc_rows: Vec<super::ssvc::SsvcRow> = sqlx::query_as(
                "SELECT cve_id, provider, role, version, assessed_at, exploitation, automatable, technical_impact, fetched_at FROM ssvc_assessments WHERE cve_id IN (SELECT value FROM json_each(?)) ORDER BY provider, role",
            ).bind(&requested_json).fetch_all(&mut *connection).await?;
            for row in ssvc_rows {
                let cve_id = row.0.clone();
                if let Some(id) = ids_by_cve.get(&cve_id) {
                    details.get_mut(id).expect("known parent").ssvc.push(super::ssvc::ssvc_info(row)?);
                }
            }
            let osv_rows: Vec<BatchedOsvRow> = sqlx::query_as(
                sqlx::AssertSqlSafe(format!("SELECT alias.alias_id, {OSV_SUMMARY_COLUMNS} FROM osv_aliases alias JOIN osv_advisories advisory ON advisory.osv_id=alias.osv_id WHERE alias.alias_id IN (SELECT value FROM json_each(?)) ORDER BY advisory.modified_at DESC, advisory.osv_id")),
            ).bind(&requested_json).fetch_all(&mut *connection).await?;
            for (cve_id, osv_id, published_at, modified_at, summary, osv_details, withdrawn_at, package_summary) in osv_rows {
                if let Some(id) = ids_by_cve.get(&cve_id) {
                    details.get_mut(id).expect("known parent").osv_advisories.push(SqlxOsvSummary { osv_id, published_at, modified_at, summary, details: osv_details, withdrawn_at, package_summary });
                }
            }
            Ok(requested.into_iter().map(|cve_id| {
                ids_by_cve.get(&cve_id).and_then(|id| details.get(id)).cloned()
            }).collect())
        })).await
    }

    pub async fn database_status(&self) -> Result<SqlxDatabaseStatus, sqlx::Error> {
        self.writer.with_connection(|connection| Box::pin(async move {
            sqlx::query_as("SELECT (SELECT COUNT(*) FROM cve) AS cve_count, (SELECT COUNT(*) FROM osv_advisories) AS osv_count, (SELECT COUNT(*) FROM cwe) AS cwe_count, (SELECT COUNT(*) FROM capec) AS capec_count, (SELECT COUNT(*) FROM capec_category) AS capec_category_count, (SELECT COUNT(*) FROM capec_view) AS capec_view_count, (SELECT COUNT(*) FROM capec_external_reference) AS capec_reference_count, (SELECT COUNT(*) FROM cve_affected) AS affected_count, (SELECT COUNT(*) FROM cve_cvss) AS cvss_count, (SELECT MAX(updated_at) FROM cve) AS latest_cve_updated_at")
                .fetch_one(connection).await
        })).await
    }

    /// Returns the newest CVE update timestamp without scanning unrelated table counts.
    /// The TUI uses this lightweight value for its status line on startup and after update.
    pub async fn latest_cve_updated_at(&self) -> Result<Option<String>, sqlx::Error> {
        self.writer
            .with_connection(|connection| {
                Box::pin(async move {
                    sqlx::query_scalar(
                        "SELECT updated_at FROM cve ORDER BY updated_at DESC, cve_id DESC LIMIT 1",
                    )
                    .fetch_optional(connection)
                    .await
                })
            })
            .await
    }

    pub async fn kev_entries(
        &self,
        cve_id: Option<&str>,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<SqlxKevEntry>, sqlx::Error> {
        let cve_id = cve_id.map(str::to_owned);
        self.writer.with_connection(|connection| Box::pin(async move {
            sqlx::query_as("SELECT kev.cve_id, kev.vendor_project, kev.product, kev.vulnerability_name, COALESCE(kev.date_added, '') AS date_added, kev.due_date FROM kev_entries AS kev WHERE (? IS NULL OR kev.cve_id=?) ORDER BY kev.date_added DESC, kev.cve_id LIMIT ? OFFSET ?")
                .bind(&cve_id).bind(&cve_id).bind(limit.max(1)).bind(offset.max(0)).fetch_all(connection).await
        })).await
    }

    pub async fn search_epss_risk(
        &self,
        min_score: Option<f64>,
        min_percentile: Option<f64>,
        include_rejected: bool,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<SqlxEpssRisk>, sqlx::Error> {
        self.writer.with_connection(|connection| Box::pin(async move {
            sqlx::query_as("SELECT cve.cve_id, epss.epss, epss.percentile, EXISTS(SELECT 1 FROM kev_entries WHERE kev_entries.cve_id=cve.cve_id) AS kev_listed FROM epss_current AS epss JOIN cve ON cve.cve_id=epss.cve_id WHERE (? OR cve.state=0) AND (? IS NULL OR epss.epss>=?) AND (? IS NULL OR epss.percentile>=?) ORDER BY epss.epss DESC, epss.percentile DESC, cve.cve_id LIMIT ? OFFSET ?")
                .bind(include_rejected).bind(min_score).bind(min_score).bind(min_percentile).bind(min_percentile).bind(limit.max(1)).bind(offset.max(0)).fetch_all(connection).await
        })).await
    }

    pub async fn source_sync_states(&self) -> Result<Vec<SqlxSourceSyncState>, sqlx::Error> {
        self.writer.with_connection(|connection| Box::pin(async move {
            sqlx::query_as("SELECT source, last_attempt_at, last_success_at, status, last_cursor, error_message FROM source_sync_state ORDER BY source")
                .fetch_all(connection).await
        })).await
    }

    /// Returns the cursor from the last successfully committed OSV synchronization.
    ///
    /// The cursor only advances on success, so it stays valid while a later attempt is running
    /// or has failed; the next sync resumes from it instead of downloading every snapshot.
    pub async fn osv_sync_cursor(&self) -> Result<Option<String>, sqlx::Error> {
        self.writer
            .with_connection(|connection| {
                Box::pin(async move {
                    sqlx::query_scalar(
                        "SELECT last_cursor FROM source_sync_state WHERE source='OSV'",
                    )
                    .fetch_optional(connection)
                    .await
                    .map(Option::flatten)
                })
            })
            .await
    }

    pub async fn metadata_value(&self, key: &str) -> Result<Option<String>, sqlx::Error> {
        let key = key.to_owned();
        self.writer
            .with_connection(|connection| {
                Box::pin(async move {
                    sqlx::query_scalar("SELECT value FROM app_metadata WHERE key=?")
                        .bind(key)
                        .fetch_optional(connection)
                        .await
                })
            })
            .await
    }

    /// Stores an application metadata value, replacing any previous one.
    pub async fn set_metadata_value(&self, key: &str, value: &str) -> Result<(), sqlx::Error> {
        let key = key.to_owned();
        let value = value.to_owned();
        self.writer.with_connection(|connection| Box::pin(async move {
            sqlx::query("INSERT INTO app_metadata (key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at")
                .bind(key).bind(value).bind(chrono::Utc::now().to_rfc3339()).execute(connection).await?;
            Ok(())
        })).await
    }

    /// Replaces CWE metadata and `ChildOf` relationships.
    ///
    /// Catalog data replaces placeholder rows created during CVE import.
    pub async fn upsert_cwe_catalog(
        &self,
        catalog: &WeaknessCatalog,
    ) -> Result<usize, sqlx::Error> {
        let mut entries = Vec::new();
        if let Some(weaknesses) = &catalog.weaknesses {
            entries.extend(weaknesses.weakness.iter().map(|weakness| {
                let parent_id = weakness.related_weaknesses.as_ref().and_then(|relations| {
                    relations
                        .related_weakness
                        .iter()
                        .find(|relation| matches!(relation.nature, RelatedNature::ChildOf))
                        .map(|relation| relation.cwe_id)
                });
                (
                    weakness.id,
                    weakness.description.clone(),
                    weakness.status.as_ref().to_owned(),
                    parent_id,
                )
            }));
        }
        if let Some(categories) = &catalog.categories {
            entries.extend(categories.category.iter().map(|category| {
                (
                    category.id,
                    category.name.clone(),
                    category.status.as_ref().to_owned(),
                    None,
                )
            }));
        }
        if let Some(groupings) = &catalog.groupings {
            entries.extend(groupings.grouping.iter().map(|grouping| {
                (
                    grouping.id,
                    grouping.name.clone(),
                    grouping.status.as_ref().to_owned(),
                    None,
                )
            }));
        }
        if let Some(views) = &catalog.views {
            entries.extend(views.view.iter().map(|view| {
                (
                    view.id,
                    view.name.clone(),
                    view.status.as_ref().to_owned(),
                    None,
                )
            }));
        }
        let count = entries.len();
        self.writer
            .with_connection(|connection| {
                Box::pin(async move {
                    let mut transaction = connection.begin().await?;
                    for chunk in entries.chunks(2_000) {
                        let mut query = QueryBuilder::<Sqlite>::new(
                            "INSERT INTO cwe (id, description, status, parent_id) ",
                        );
                        query.push_values(chunk, |mut row, (id, description, status, parent_id)| {
                            row.push_bind(id)
                                .push_bind(description)
                                .push_bind(status)
                                .push_bind(parent_id);
                        });
                        query.push(" ON CONFLICT(id) DO UPDATE SET description=excluded.description, status=excluded.status, parent_id=excluded.parent_id");
                        query.build().execute(&mut *transaction).await?;
                    }
                    transaction.commit().await?;
                    Ok(count)
                })
            })
            .await
    }

    pub async fn mark_cve_asset_applied(
        &self,
        filename: &str,
        source_url: &str,
    ) -> Result<(), sqlx::Error> {
        let filename = filename.to_owned();
        let source_url = source_url.to_owned();
        self.writer.with_connection(|connection| Box::pin(async move {
            sqlx::query("INSERT INTO app_metadata (key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at")
                .bind(format!("cve_asset:{filename}")).bind(source_url).bind(chrono::Utc::now().to_rfc3339()).execute(connection).await?;
            Ok(())
        })).await
    }

    /// Imports one CVE record.
    pub async fn import_cve_raw_json(&self, raw_json: String) -> Result<(), sqlx::Error> {
        self.import_cve_raw_jsons(vec![raw_json]).await.map(|_| ())
    }

    /// Imports a CVE batch in one writer transaction. Parsing and ZIP decoding happen before this
    /// call, while every normalized write remains owned by the single physical SQLite connection.
    pub async fn import_cve_raw_jsons(&self, records: Vec<String>) -> Result<usize, sqlx::Error> {
        Ok(self
            .import_cve_raw_jsons_with_search(records, true, false)
            .await?
            .len())
    }

    /// Imports a batch while deferring global search-index maintenance to the caller.
    pub async fn import_cve_raw_jsons_deferred_search(
        &self,
        records: Vec<String>,
    ) -> Result<usize, sqlx::Error> {
        Ok(self
            .import_cve_raw_jsons_with_search(records, false, false)
            .await?
            .len())
    }

    /// As above, but returns the parent identifiers whose search rows must be refreshed.
    pub async fn import_cve_raw_jsons_deferred_search_with_ids(
        &self,
        records: Vec<String>,
    ) -> Result<(usize, Vec<String>), sqlx::Error> {
        let cve_ids = self
            .import_cve_raw_jsons_with_search(records, false, false)
            .await?;
        Ok((cve_ids.len(), cve_ids))
    }

    /// Imports a full-replacement batch into an empty database without conflict checks or stale
    /// child deletion. Callers must prepare the CVE bulk-load mode before using this path.
    pub async fn import_cve_raw_jsons_bulk_init(
        &self,
        records: Vec<String>,
    ) -> Result<usize, sqlx::Error> {
        Ok(self
            .import_cve_raw_jsons_with_search(records, false, true)
            .await?
            .len())
    }

    /// Writes a batch and returns the CVE identifier of every record in input order.
    async fn import_cve_raw_jsons_with_search(
        &self,
        records: Vec<String>,
        update_search: bool,
        bulk_init: bool,
    ) -> Result<Vec<String>, sqlx::Error> {
        self.writer
            .with_connection(|connection| {
                Box::pin(async move {
                    let mut transaction = connection.begin().await?;
                    // Updating external-content FTS once per normalized CVE is substantially
                    // slower than rebuilding its stable-rowid index once for the whole batch.
                    // DDL is transactional in SQLite: any error rolls the trigger drop back.
                    schema::suspend_cve_search_sync(&mut transaction).await?;
                    sqlx::query("INSERT OR IGNORE INTO db_sources (source, display_name, source_type, default_filename, raw_format) VALUES ('CVE', 'CVE List V5', 'vulnerability_db', 'all_CVEs_at_midnight.zip', 'json')")
                        .execute(&mut *transaction)
                        .await?;
                    let mut imported_ids = Vec::with_capacity(records.len());
                    let mut remaining = records.into_iter();
                    // Parse one batch ahead so CPU work overlaps the single SQLite writer. Small
                    // batches bound the parsed rows held in memory independently of the caller's
                    // ZIP chunk, which still commits as one transaction.
                    let mut parsing = Self::spawn_cve_batch_parser(&mut remaining);
                    while let Some(task) = parsing {
                        let records = task
                            .await
                            .map_err(|error| {
                                sqlx::Error::Protocol(format!("CVE parser task panicked: {error}"))
                            })?
                            .map_err(sqlx::Error::Protocol)?;
                        parsing = Self::spawn_cve_batch_parser(&mut remaining);
                        Self::write_cve_identifiers(&mut transaction, &records, bulk_init).await?;
                        let cve_ids =
                            Self::write_cve_parents(&mut transaction, &records, bulk_init).await?;
                        if !bulk_init {
                            Self::delete_existing_cve_children(&mut transaction, &records).await?;
                        }
                        Self::insert_cve_children(&mut transaction, &records, &cve_ids).await?;
                        replace_ssvc_for_cves(&mut transaction, &records, bulk_init).await?;
                        imported_ids
                            .extend(records.into_iter().map(|record| record.parent.cve_id));
                    }
                    if update_search {
                        rebuild_cve_search(&mut transaction).await?;
                    }
                    schema::restore_cve_search_sync(&mut transaction).await?;
                    transaction.commit().await?;
                    Ok(imported_ids)
                })
            })
            .await
    }

    /// Populates CVE identifier master nodes in bulk. Edges are rebuilt from their normalized
    /// sources after the import, so this needs no row-at-a-time graph maintenance.
    async fn write_cve_identifiers(
        transaction: &mut sqlx::SqliteConnection,
        records: &[CveBatchInput],
        insert_only: bool,
    ) -> Result<(), sqlx::Error> {
        let now = chrono::Utc::now().to_rfc3339();
        // Five bindings per row: keep each statement below SQLite's variable limit.
        for chunk in records.chunks(5_000) {
            let mut builder = QueryBuilder::<Sqlite>::new(
                "INSERT INTO vulnerability_identifiers (identifier, identifier_type, source, first_seen_at, last_seen_at) ",
            );
            builder.push_values(chunk, |mut row, CveBatchInput { parent, .. }| {
                row.push_bind(&parent.cve_id)
                    .push_bind("cve")
                    .push_bind("CVE")
                    .push_bind(&now)
                    .push_bind(&now);
            });
            if !insert_only {
                builder.push(" ON CONFLICT(identifier) DO UPDATE SET identifier_type='cve', last_seen_at=excluded.last_seen_at");
            }
            builder.build().execute(&mut *transaction).await?;
        }
        Ok(())
    }

    /// Removes stale normalized children in set-based statements before re-inserting a batch.
    /// Cascades from `cve_affected` also remove affected-version descendants.
    async fn delete_existing_cve_children(
        transaction: &mut sqlx::SqliteConnection,
        records: &[CveBatchInput],
    ) -> Result<(), sqlx::Error> {
        for chunk in records.chunks(900) {
            for table in ["cve_affected", "cve_cvss", "cve_cwe"] {
                let mut query = QueryBuilder::<Sqlite>::new(format!(
                    "DELETE FROM {table} WHERE cve_db_id IN (SELECT id FROM cve WHERE cve_id IN ("
                ));
                let mut separated = query.separated(", ");
                for CveBatchInput { parent, .. } in chunk {
                    separated.push_bind(&parent.cve_id);
                }
                query.push("))");
                query.build().execute(&mut *transaction).await?;
            }
        }
        Ok(())
    }

    fn cve_parent_input(raw_json: String, value: &Value) -> Result<CveParentInput, sqlx::Error> {
        let metadata = value
            .get("cveMetadata")
            .ok_or_else(|| sqlx::Error::Protocol("CVE record is missing cveMetadata".to_owned()))?;
        let cve_id = metadata
            .get("cveId")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                sqlx::Error::Protocol("CVE record is missing cveMetadata.cveId".to_owned())
            })?
            .to_owned();
        let state = match metadata.get("state").and_then(Value::as_str) {
            Some("PUBLISHED") => 0,
            Some("REJECTED") => 1,
            Some(other) => {
                return Err(sqlx::Error::Protocol(format!(
                    "unsupported CVE state: {other}"
                )));
            }
            None => {
                return Err(sqlx::Error::Protocol(
                    "CVE record is missing cveMetadata.state".to_owned(),
                ));
            }
        };
        let published_value = metadata
            .get("datePublished")
            .and_then(Value::as_str)
            .unwrap_or("1970-01-01T00:00:00Z");
        let published_at = canonical_cve_utc(published_value).map_err(|error| {
            sqlx::Error::Protocol(format!(
                "invalid CVE published timestamp for {cve_id} ({published_value:?}): {error}"
            ))
        })?;
        let updated_value = metadata
            .get("dateUpdated")
            .and_then(Value::as_str)
            .unwrap_or(&published_at);
        let updated_at = canonical_cve_utc(updated_value).map_err(|error| {
            sqlx::Error::Protocol(format!(
                "invalid CVE updated timestamp for {cve_id} ({updated_value:?}): {error}"
            ))
        })?;
        let cna = value.pointer("/containers/cna");
        let title = cna
            .and_then(|cna| cna.get("title"))
            .and_then(Value::as_str)
            .unwrap_or(&cve_id)
            .to_owned();
        let description_en = cna
            .and_then(|cna| cna.get("descriptions"))
            .and_then(Value::as_array)
            .and_then(|descriptions| {
                descriptions
                    .iter()
                    .find(|description| {
                        description.get("lang").and_then(Value::as_str) == Some("en")
                    })
                    .or_else(|| descriptions.first())
            })
            .and_then(|description| description.get("value"))
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);
        let references = cve_references(cna, value.pointer("/containers/adp"));
        let reference_text = references
            .iter()
            .map(|reference| {
                format!(
                    "{} {} {}",
                    reference.url,
                    reference.name.clone().unwrap_or_default(),
                    reference.tags_json
                )
            })
            .collect::<Vec<_>>()
            .join(" ");
        Ok(CveParentInput {
            cve_id,
            state,
            published_at,
            updated_at,
            title,
            description_en,
            serial: metadata.get("serial").and_then(Value::as_i64).unwrap_or(0),
            reference_text,
            raw_json,
        })
    }

    async fn write_cve_parents(
        transaction: &mut sqlx::SqliteConnection,
        records: &[CveBatchInput],
        insert_only: bool,
    ) -> Result<ahash::AHashMap<String, i64>, sqlx::Error> {
        for chunk in records.chunks(2_000) {
            let mut builder = QueryBuilder::<Sqlite>::new(
                "INSERT INTO cve (cve_id, state, published_at, updated_at, serial, title, description_en, reference_text, raw_json) ",
            );
            builder.push_values(chunk, |mut row, CveBatchInput { parent, .. }| {
                row.push_bind(&parent.cve_id)
                    .push_bind(parent.state)
                    .push_bind(&parent.published_at)
                    .push_bind(&parent.updated_at)
                    .push_bind(parent.serial)
                    .push_bind(&parent.title)
                    .push_bind(&parent.description_en)
                    .push_bind(&parent.reference_text)
                    .push_bind(&parent.raw_json);
            });
            if !insert_only {
                builder.push(" ON CONFLICT(cve_id) DO UPDATE SET state=excluded.state, published_at=excluded.published_at, updated_at=excluded.updated_at, serial=excluded.serial, title=excluded.title, description_en=excluded.description_en, reference_text=excluded.reference_text, raw_json=excluded.raw_json");
            }
            builder.build().execute(&mut *transaction).await?;
        }
        let mut ids = ahash::AHashMap::with_capacity(records.len());
        for chunk in records.chunks(900) {
            let mut query =
                QueryBuilder::<Sqlite>::new("SELECT cve_id, id FROM cve WHERE cve_id IN (");
            let mut separated = query.separated(", ");
            for CveBatchInput { parent, .. } in chunk {
                separated.push_bind(&parent.cve_id);
            }
            query.push(")");
            for row in query.build().fetch_all(&mut *transaction).await? {
                ids.insert(row.try_get("cve_id")?, row.try_get("id")?);
            }
        }
        Ok(ids)
    }

    /// Starts parsing the next batch off the async workers, or returns `None` at the end of input.
    fn spawn_cve_batch_parser(
        remaining: &mut std::vec::IntoIter<String>,
    ) -> Option<tokio::task::JoinHandle<Result<Vec<CveBatchInput>, String>>> {
        let batch = remaining
            .by_ref()
            .take(CVE_NORMALIZE_BATCH_SIZE)
            .collect::<Vec<_>>();
        (!batch.is_empty()).then(|| {
            tokio::task::spawn_blocking(move || {
                batch.into_par_iter().map(Self::cve_batch_input).collect()
            })
        })
    }

    /// Parses one record and extracts every row it writes.
    fn cve_batch_input(raw_json: String) -> Result<CveBatchInput, String> {
        let mut bytes = raw_json.as_bytes().to_vec();
        let value: Value = simd_json::from_slice(&mut bytes)
            .map_err(|error| format!("invalid CVE JSON: {error}"))?;
        drop(bytes);
        let parent = Self::cve_parent_input(raw_json, &value).map_err(|error| error.to_string())?;
        let ssvc = assessments_from_cve(&value)?;
        let mut cvss = Vec::new();
        let mut cwes = Vec::new();
        let mut affected = Vec::new();
        let cna = value.pointer("/containers/cna");
        if let Some(metrics) = cna
            .and_then(|value| value.get("metrics"))
            .and_then(Value::as_array)
        {
            for (source, metric) in metrics
                .iter()
                .flat_map(|metric| metric.as_object().into_iter().flat_map(|map| map.iter()))
            {
                let Some(metric) = metric.as_object() else {
                    continue;
                };
                let Some(version) = metric.get("version").and_then(Value::as_str) else {
                    continue;
                };
                cvss.push((
                    version.to_owned(),
                    metric.get("baseScore").and_then(Value::as_f64),
                    metric
                        .get("baseSeverity")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned),
                    metric
                        .get("vectorString")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned),
                    source.to_owned(),
                ));
            }
        }
        if let Some(problem_types) = cna
            .and_then(|value| value.get("problemTypes"))
            .and_then(Value::as_array)
        {
            for description in problem_types.iter().flat_map(|problem_type| {
                problem_type
                    .get("descriptions")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
            }) {
                let Some(cwe_id) = description
                    .get("cweId")
                    .and_then(Value::as_str)
                    .and_then(|value| value.strip_prefix("CWE-"))
                    .and_then(|value| value.parse::<i64>().ok())
                else {
                    continue;
                };
                let description = description
                    .get("description")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned);
                cwes.push((cwe_id, description));
            }
        }
        if let Some(items) = cna
            .and_then(|value| value.get("affected"))
            .and_then(Value::as_array)
        {
            for item in items {
                let versions = item
                    .get("versions")
                    .and_then(Value::as_array)
                    .map(|versions| {
                        versions
                            .iter()
                            .map(|version| CveStoredVersion {
                                version: version
                                    .get("version")
                                    .and_then(Value::as_str)
                                    .map(ToOwned::to_owned),
                                status: version
                                    .get("status")
                                    .and_then(Value::as_str)
                                    .map(ToOwned::to_owned),
                                version_type: version
                                    .get("versionType")
                                    .and_then(Value::as_str)
                                    .map(ToOwned::to_owned),
                                less_than: version
                                    .get("lessThan")
                                    .and_then(Value::as_str)
                                    .map(ToOwned::to_owned),
                                less_than_or_equal: version
                                    .get("lessThanOrEqual")
                                    .and_then(Value::as_str)
                                    .map(ToOwned::to_owned),
                                changes: version
                                    .get("changes")
                                    .and_then(Value::as_array)
                                    .into_iter()
                                    .flatten()
                                    .filter_map(|change| {
                                        Some(CveStoredVersionChange {
                                            at: change.get("at")?.as_str()?.to_owned(),
                                            status: change.get("status")?.as_str()?.to_owned(),
                                        })
                                    })
                                    .collect(),
                            })
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default();
                let version_text = versions
                    .iter()
                    .filter_map(|version| version.version.as_deref())
                    .collect::<Vec<_>>()
                    .join(" ");
                let versions_json = serde_json::to_string(&versions)
                    .map_err(|error| format!("failed to encode affected versions: {error}"))?;
                affected.push((
                    item.get("vendor")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned),
                    item.get("product")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned),
                    item.get("packageName")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned),
                    item.get("collectionURL")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned),
                    item.get("defaultStatus")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned),
                    version_text,
                    versions_json,
                ));
            }
        }
        Ok(CveBatchInput {
            parent,
            cvss,
            cwes,
            affected,
            ssvc,
        })
    }

    async fn insert_cve_children(
        transaction: &mut sqlx::SqliteConnection,
        records: &[CveBatchInput],
        cve_ids: &ahash::AHashMap<String, i64>,
    ) -> Result<(), sqlx::Error> {
        let mut cvss_rows = Vec::<(i64, &CvssInput)>::new();
        let mut affected_rows = Vec::<(i64, &AffectedInput)>::new();
        let mut cwe_catalog = BTreeMap::<i64, Option<&str>>::new();
        let mut cwe_links = Vec::<(i64, i64)>::new();

        for record in records {
            let cve_id = &record.parent.cve_id;
            let cve_db_id = *cve_ids.get(cve_id).ok_or_else(|| {
                sqlx::Error::Protocol(format!("missing staged CVE row: {cve_id}"))
            })?;
            cvss_rows.extend(record.cvss.iter().map(|row| (cve_db_id, row)));
            affected_rows.extend(record.affected.iter().map(|row| (cve_db_id, row)));
            for (cwe_id, description) in &record.cwes {
                // The first available description of a CWE wins.
                let current = cwe_catalog.entry(*cwe_id).or_default();
                *current = current.or(description.as_deref());
                cwe_links.push((cve_db_id, *cwe_id));
            }
        }

        let cwe_rows = cwe_catalog.into_iter().collect::<Vec<_>>();
        for chunk in cwe_rows.chunks(8_000) {
            let mut query = QueryBuilder::<Sqlite>::new("INSERT INTO cwe(id, description) ");
            query.push_values(chunk, |mut row, (id, description)| {
                row.push_bind(id).push_bind(description);
            });
            query.push(" ON CONFLICT(id) DO UPDATE SET description=COALESCE(excluded.description, cwe.description)");
            query.build().execute(&mut *transaction).await?;
        }
        for chunk in cvss_rows.chunks(4_000) {
            let mut query = QueryBuilder::<Sqlite>::new(
                "INSERT INTO cve_cvss(cve_db_id, version, base_score, base_severity, vector_string, source, raw_json) ",
            );
            query.push_values(chunk, |mut row, (cve_db_id, value)| {
                row.push_bind(cve_db_id)
                    .push_bind(&value.0)
                    .push_bind(value.1)
                    .push_bind(&value.2)
                    .push_bind(&value.3)
                    .push_bind(&value.4)
                    .push_bind("{}");
            });
            query.build().execute(&mut *transaction).await?;
        }
        for chunk in cwe_links.chunks(8_000) {
            let mut query =
                QueryBuilder::<Sqlite>::new("INSERT OR IGNORE INTO cve_cwe(cve_db_id, cwe_id) ");
            query.push_values(chunk, |mut row, value| {
                row.push_bind(value.0).push_bind(value.1);
            });
            query.build().execute(&mut *transaction).await?;
        }
        for chunk in affected_rows.chunks(3_000) {
            let mut query = QueryBuilder::<Sqlite>::new(
                "INSERT INTO cve_affected(cve_db_id, vendor, product, package_name, collection_url, default_status, version_text, raw_json) ",
            );
            query.push_values(chunk, |mut row, (cve_db_id, value)| {
                row.push_bind(cve_db_id)
                    .push_bind(&value.0)
                    .push_bind(&value.1)
                    .push_bind(&value.2)
                    .push_bind(&value.3)
                    .push_bind(&value.4)
                    .push_bind(&value.5)
                    .push_bind(&value.6);
            });
            query.build().execute(&mut *transaction).await?;
        }
        Ok(())
    }
}

const CVE_SUMMARY_COLUMNS: &str =
    "SELECT c.cve_id, c.state, c.published_at, c.updated_at, c.title, c.description_en FROM ";
const BEST_CVSS_SCORE: &str = "(SELECT MAX(base_score) FROM cve_cvss WHERE cve_db_id=c.id)";

/// Builds the page statement of an advanced search.
pub(super) fn cve_page_query(
    filters: &PreparedCveFilters,
    limit: i64,
    offset: i64,
) -> QueryBuilder<Sqlite> {
    let sort_order = filters.sort_order();
    let driver = filters.driver();
    let sorts_every_match = matches!(
        sort_order,
        CveSummarySortOrder::CveIdAsc
            | CveSummarySortOrder::CveIdDesc
            | CveSummarySortOrder::ScoreAsc
            | CveSummarySortOrder::ScoreDesc
    );
    let state = if filters.include_rejected() {
        ""
    } else {
        " AND c.state=0"
    };
    let mut query = QueryBuilder::<Sqlite>::new(CVE_SUMMARY_COLUMNS);
    if sorts_every_match && driver != CveDriver::Planner {
        // No index provides this order. Rank the matches from index entries alone, then read
        // `cve` rows in rank order until the page is full. `LIMIT -1` keeps SQLite from dropping
        // the subquery's ordering, and CROSS JOIN keeps the ranked side as the outer loop.
        query
            .push("(SELECT c.id AS id FROM cve AS c")
            .push(driver.index_hint());
        let mut score = BEST_CVSS_SCORE;
        if !filters.has_range()
            && matches!(
                sort_order,
                CveSummarySortOrder::ScoreAsc | CveSummarySortOrder::ScoreDesc
            )
        {
            // Aggregating once is cheaper than one lookup per CVE when most CVEs are ranked.
            query.push(" LEFT JOIN (SELECT cve_db_id, MAX(base_score) AS score FROM cve_cvss GROUP BY cve_db_id) AS best ON best.cve_db_id=c.id");
            score = "best.score";
        }
        query.push(" WHERE 1=1");
        filters.push_predicates(&mut query, false);
        push_cve_order(&mut query, sort_order, false, score);
        query
            .push(" LIMIT -1) AS page CROSS JOIN cve AS c ON c.id=page.id WHERE 1=1")
            .push(state);
    } else {
        query
            .push("cve AS c")
            .push(driver.index_hint())
            .push(" WHERE 1=1")
            .push(state);
        filters.push_predicates(&mut query, true);
        push_cve_order(
            &mut query,
            sort_order,
            filters.orders_ties_by_index(),
            BEST_CVSS_SCORE,
        );
    }
    query
        .push(" LIMIT ")
        .push_bind(limit)
        .push(" OFFSET ")
        .push_bind(offset);
    query
}

/// Groups affected rows by CVE. The unary plus keeps SQLite from walking the CVE lookup index to
/// get this grouping, which would read every wide affected row instead of a narrow index.
const GROUP_AFFECTED_BY_CVE: &str = " GROUP BY +affected.cve_db_id";

/// Tie order for [`push_ranked_page_end`] that the update index provides.
const NEWEST_UPDATE_FIRST: &str = "c.updated_at DESC, c.cve_id DESC";

/// Starts a page query over matches ranked by a subquery that yields `id` and `rank`, lowest rank
/// first. Append that subquery, then call [`push_ranked_page_end`].
///
/// `cve` rows embed the raw record, so ranking reads only the `driver` index and the subquery's
/// tables. `LIMIT -1` keeps SQLite from dropping the subquery's ordering, and CROSS JOIN keeps the
/// ranked side as the outer loop, which reads `cve` rows only until the page is full.
///
/// Pass the driver whose index holds the tie order. It is absent only while a bulk load defers index creation.
pub(super) async fn start_ranked_page(
    connection: &mut SqliteConnection,
    driver: CveDriver,
) -> Result<QueryBuilder<Sqlite>, sqlx::Error> {
    let mut query = QueryBuilder::new(CVE_SUMMARY_COLUMNS);
    query.push("(SELECT c.id AS id FROM cve AS c");
    let hint = driver.index_hint();
    if has_index(connection, hint.trim_start_matches(" INDEXED BY ")).await? {
        query.push(hint);
    }
    query.push(" CROSS JOIN (");
    Ok(query)
}

pub(super) fn push_ranked_page_end(
    query: &mut QueryBuilder<Sqlite>,
    tie_order: &str,
    include_rejected: bool,
    limit: i64,
    offset: i64,
) {
    query
        .push(") AS hit ON hit.id=c.id ORDER BY hit.rank IS NULL, hit.rank, ")
        .push(tie_order)
        .push(" LIMIT -1) AS page CROSS JOIN cve AS c ON c.id=page.id")
        .push(if include_rejected {
            ""
        } else {
            " WHERE c.state=0"
        })
        .push(" LIMIT ")
        .push_bind(limit.max(1))
        .push(" OFFSET ")
        .push_bind(offset.max(0));
}

/// Appends the affected rows that pass the vendor and collection filters. `names_hint` comes from
/// [`optional_index_hint`]; an exact vendor is better served by a seek in the vendor index.
fn push_affected_source(
    query: &mut QueryBuilder<Sqlite>,
    names_hint: String,
    vendor: Option<&str>,
    vendor_exact: bool,
    exclude_wordpress_collection: bool,
) {
    query.push(" FROM cve_affected AS affected");
    if vendor.is_none() || !vendor_exact {
        query.push(names_hint);
    }
    query.push(" WHERE 1=1");
    if let Some(vendor) = vendor {
        query
            .push(if vendor_exact {
                " AND affected.vendor="
            } else {
                " AND affected.vendor LIKE "
            })
            .push_bind(vendor.to_owned());
    }
    if exclude_wordpress_collection {
        query.push(" AND COALESCE(affected.collection_url, '') NOT LIKE '%wordpress.org%'");
    }
}

/// Ranks exact product or package names first, then names with the text at a word boundary.
fn push_product_rank(query: &mut QueryBuilder<Sqlite>, product: Option<&str>) {
    let Some(product) = product else {
        query.push("0");
        return;
    };
    query
        .push("CASE WHEN affected.product=")
        .push_bind(product.to_owned())
        .push(" OR affected.package_name=")
        .push_bind(product.to_owned())
        .push(" THEN 0 WHEN ");
    let mut separator = "";
    for column in ["affected.product", "affected.package_name"] {
        for pattern in [
            format!("{product} %"),
            format!("% {product}"),
            format!("{product}-%"),
            format!("%-{product}"),
        ] {
            query
                .push(separator)
                .push(column)
                .push(" LIKE ")
                .push_bind(pattern);
            separator = " OR ";
        }
    }
    query.push(" THEN 1 ELSE 2 END");
}

pub(super) const AFFECTED_NAMES_INDEX: &str = "idx_cve_affected_names";

/// Returns an `INDEXED BY` clause for an optional covering index, or nothing when it is missing.
///
/// The clause is needed because SQLite estimates a scan of an analyzed table as cheaper than a
/// scan of a covering index with several text columns. It does not know that `raw_json` makes the
/// table rows many times wider.
pub(super) async fn optional_index_hint(
    connection: &mut SqliteConnection,
    name: &str,
) -> Result<String, sqlx::Error> {
    Ok(if has_index(connection, name).await? {
        format!(" INDEXED BY {name}")
    } else {
        String::new()
    })
}

/// Whether an optional index exists. Databases built before it was introduced remain valid.
async fn has_index(connection: &mut SqliteConnection, name: &str) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='index' AND name=?)")
        .bind(name)
        .fetch_one(connection)
        .await
}

/// Builds the exact-count statement of an advanced search.
pub(super) fn cve_count_query(
    filters: &PreparedCveFilters,
    has_rejected_index: bool,
) -> QueryBuilder<Sqlite> {
    let mut query = QueryBuilder::<Sqlite>::new("SELECT COUNT(*) FROM cve AS c");
    let driver = filters.driver();
    let index_only = filters.include_rejected() || has_rejected_index;
    if index_only {
        query.push(driver.index_hint());
    }
    query.push(" WHERE 1=1");
    if !filters.include_rejected() {
        // Excluding the few rejected IDs avoids reading a large `cve` row per match for `state`.
        query.push(if has_rejected_index && driver != CveDriver::Planner {
            " AND c.id NOT IN (SELECT id FROM cve INDEXED BY idx_cve_rejected WHERE state<>0)"
        } else {
            " AND c.state=0"
        });
    }
    filters.push_predicates(&mut query, false);
    query
}

fn push_cve_order(
    query: &mut QueryBuilder<Sqlite>,
    sort_order: CveSummarySortOrder,
    index_ties: bool,
    score: &str,
) {
    let (descending, primary) = match sort_order {
        // Relation rank is only meaningful for identifier-graph searches. Keep the normal CVE
        // list deterministic when no graph ranking is available.
        CveSummarySortOrder::PublishedAsc | CveSummarySortOrder::RelationRankAsc => {
            (false, "c.published_at ASC, ".to_owned())
        }
        CveSummarySortOrder::PublishedDesc | CveSummarySortOrder::RelationRankDesc => {
            (true, "c.published_at DESC, ".to_owned())
        }
        CveSummarySortOrder::UpdatedAsc => (false, "c.updated_at ASC, ".to_owned()),
        CveSummarySortOrder::UpdatedDesc => (true, "c.updated_at DESC, ".to_owned()),
        CveSummarySortOrder::CveIdAsc => (false, String::new()),
        CveSummarySortOrder::CveIdDesc => (true, String::new()),
        CveSummarySortOrder::ScoreAsc => (false, format!("{score} IS NULL ASC, {score} ASC, ")),
        CveSummarySortOrder::ScoreDesc => (true, format!("{score} IS NULL ASC, {score} DESC, ")),
    };
    query
        .push(" ORDER BY ")
        .push(primary)
        .push(match (index_ties, descending) {
            (true, false) => "c.cve_id ASC",
            (true, true) => "c.cve_id DESC",
            (false, false) => CVE_ID_ASC_KEYS,
            (false, true) => CVE_ID_DESC_KEYS,
        });
}
