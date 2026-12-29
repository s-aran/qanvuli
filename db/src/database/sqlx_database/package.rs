use super::*;

impl SqlxDatabase {
    pub async fn search_cve_summaries_by_affected_component_with_state_scope(
        &self,
        search: SqlxAffectedComponentSearch,
    ) -> Result<Vec<CveSummary>, sqlx::Error> {
        let SqlxAffectedComponentSearch {
            vendor,
            component,
            published_since,
            updated_since,
            state_scope,
            limit,
            offset,
        } = search;
        let include_rejected = state_scope == CveStateScope::IncludeRejected;
        self.writer
            .with_connection(|connection| {
                Box::pin(async move {
                    let names = super::cve::optional_index_hint(
                        &mut *connection,
                        super::cve::AFFECTED_NAMES_INDEX,
                    )
                    .await?;
                    let rows: Vec<SqlxCveSummary> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
                        // The publication index yields this order, so the walk stops once the page
                        // is full and reads `cve` rows only for matching components.
                        "SELECT c.cve_id, c.state, c.published_at, c.updated_at, c.title, c.description_en FROM cve AS c INDEXED BY idx_cve_published_at_cve_id WHERE c.id IN (SELECT a.cve_db_id FROM cve_affected AS a{names} WHERE (? IS NULL OR a.vendor LIKE '%' || ? || '%') AND (a.product LIKE '%' || ? || '%' OR a.package_name LIKE '%' || ? || '%')) AND (? OR c.state=0) AND (? IS NULL OR c.published_at>=?) AND (? IS NULL OR c.updated_at>=?) ORDER BY c.published_at DESC, c.cve_id DESC LIMIT ? OFFSET ?",
                    )))
                    .bind(&vendor)
                    .bind(&vendor)
                    .bind(&component)
                    .bind(&component)
                    .bind(include_rejected)
                    .bind(&published_since)
                    .bind(&published_since)
                    .bind(&updated_since)
                    .bind(&updated_since)
                    .bind(i64::try_from(limit).unwrap_or(i64::MAX).max(1))
                    .bind(i64::try_from(offset).unwrap_or(i64::MAX))
                    .fetch_all(connection)
                    .await?;
                    Ok(rows.into_iter().map(CveSummary::from).collect())
                })
            })
            .await
    }

    pub async fn query_package_matches(
        &self,
        ecosystem: &str,
        package: &str,
        version: &str,
        purl: Option<&str>,
    ) -> Result<Vec<EnrichedFinding>, sqlx::Error> {
        let query = PackageQuery {
            ecosystem: ecosystem.to_owned(),
            package: package.to_owned(),
            version: version.to_owned(),
            purl: purl.map(str::to_owned),
        };
        Ok(self
            .query_package_matches_batch(std::slice::from_ref(&query))
            .await?
            .pop()
            .unwrap_or_default())
    }

    /// Returns whether the local OSV corpus has any non-withdrawn advisory for this package
    /// identity, independently of the queried version.
    pub async fn has_osv_package_advisory(
        &self,
        ecosystem: &str,
        package: &str,
        purl: Option<&str>,
    ) -> Result<bool, sqlx::Error> {
        let query = PackageQuery {
            ecosystem: ecosystem.to_owned(),
            package: package.to_owned(),
            version: String::new(),
            purl: purl.map(str::to_owned),
        };
        Ok(self
            .has_osv_package_advisories_batch(&[query])
            .await?
            .pop()
            .unwrap_or(false))
    }

    /// Returns local OSV coverage for every query in order, without evaluating versions.
    pub async fn has_osv_package_advisories_batch(
        &self,
        packages: &[PackageQuery],
    ) -> Result<Vec<bool>, sqlx::Error> {
        if packages.is_empty() {
            return Ok(Vec::new());
        }
        let mut packages = packages.to_vec();
        for package in &mut packages {
            validate_package_query_identity(
                &package.ecosystem,
                &package.package,
                package.purl.as_deref(),
            )?;
            package.package = normalize_package_name(&package.ecosystem, &package.package);
            package.purl = package.purl.as_deref().map(package_identity_purl);
        }
        self.writer
            .with_connection(|connection| {
                Box::pin(async move {
                    let mut coverage = vec![false; packages.len()];
                    for (batch_index, batch) in
                        packages.chunks(PACKAGE_QUERY_BATCH_SIZE).enumerate()
                    {
                        let statement = package_candidates_sql(true);
                        let rows: Vec<i64> = sqlx::query_scalar(sqlx::AssertSqlSafe(statement))
                            .bind(package_queries_json(batch)?)
                            .fetch_all(&mut *connection)
                            .await?;
                        for index in rows {
                            coverage[batch_index * PACKAGE_QUERY_BATCH_SIZE + index as usize] =
                                true;
                        }
                    }
                    Ok(coverage)
                })
            })
            .await
    }

    /// Matches package/version queries with bounded candidate scans and bounded follow-up reads
    /// for ranges, explicit versions, and CVE aliases.
    pub async fn query_package_matches_batch(
        &self,
        packages: &[PackageQuery],
    ) -> Result<Vec<Vec<EnrichedFinding>>, sqlx::Error> {
        if packages.is_empty() {
            return Ok(Vec::new());
        }
        let mut packages = packages.to_vec();
        for package in &mut packages {
            validate_package_query_identity(
                &package.ecosystem,
                &package.package,
                package.purl.as_deref(),
            )?;
            package.package = normalize_package_name(&package.ecosystem, &package.package);
            package.purl = package.purl.as_deref().map(package_identity_purl);
        }
        self.writer.with_connection(|connection| Box::pin(async move {
            let mut output = vec![Vec::new(); packages.len()];
            for (query_batch_index, package_batch) in
                packages.chunks(PACKAGE_QUERY_BATCH_SIZE).enumerate()
            {
                let input_json = package_queries_json(package_batch)?;
                let candidate_statement = package_candidates_sql(false);
                let candidates: Vec<(i64, i64, String)> =
                    sqlx::query_as(sqlx::AssertSqlSafe(candidate_statement))
                .bind(&input_json)
                .fetch_all(&mut *connection)
                .await?;

                let package_ids = candidates
                    .iter()
                    .map(|(_, id, _)| *id)
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect::<Vec<_>>();
                let mut ranges_by_package = BTreeMap::<i64, Vec<OsvRange>>::new();
                let mut versions_by_package = BTreeMap::<i64, BTreeSet<String>>::new();
                for package_id_batch in package_ids.chunks(PACKAGE_ID_BATCH_SIZE) {
                    let package_ids_json = serde_json::to_string(package_id_batch).map_err(|error| {
                        sqlx::Error::Protocol(format!("failed to encode OSV package IDs: {error}"))
                    })?;
                    let events: Vec<(i64, i64, String, String, String)> = sqlx::query_as(
                        "SELECT range.affected_package_id, range.id, range.range_type, event.event_type, event.value FROM osv_ranges AS range JOIN osv_range_events AS event ON event.range_id=range.id WHERE range.affected_package_id IN (SELECT value FROM json_each(?)) ORDER BY range.affected_package_id, range.id, event.id",
                    )
                    .bind(&package_ids_json)
                    .fetch_all(&mut *connection)
                    .await?;
                    let mut current_range = None;
                    for (package_id, range_id, range_type, event_type, value) in events {
                        let ranges = ranges_by_package.entry(package_id).or_default();
                        if current_range != Some((package_id, range_id)) {
                            current_range = Some((package_id, range_id));
                            ranges.push(OsvRange { range_type, events: Vec::new() });
                        }
                        ranges.last_mut().expect("range inserted").events.push((event_type, value));
                    }
                    let version_rows: Vec<(i64, String)> = sqlx::query_as(
                        "SELECT affected_package_id, version FROM osv_versions WHERE affected_package_id IN (SELECT value FROM json_each(?))",
                    )
                    .bind(&package_ids_json)
                    .fetch_all(&mut *connection)
                    .await?;
                    for (package_id, version) in version_rows {
                        versions_by_package.entry(package_id).or_default().insert(version);
                    }
                }

                let osv_ids = candidates
                    .iter()
                    .map(|(_, _, id)| id.clone())
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect::<Vec<_>>();
                let mut aliases_by_osv = BTreeMap::<String, Vec<String>>::new();
                for osv_id_batch in osv_ids.chunks(OSV_ID_BATCH_SIZE) {
                    let osv_ids_json = serde_json::to_string(osv_id_batch).map_err(|error| {
                        sqlx::Error::Protocol(format!("failed to encode OSV IDs: {error}"))
                    })?;
                    let alias_rows: Vec<(String, String)> = sqlx::query_as(
                        "SELECT osv_id, alias_id FROM osv_aliases WHERE osv_id IN (SELECT value FROM json_each(?)) ORDER BY osv_id, alias_id",
                    )
                    .bind(osv_ids_json)
                    .fetch_all(&mut *connection)
                    .await?;
                    for (osv_id, alias) in alias_rows {
                        aliases_by_osv.entry(osv_id).or_default().push(alias);
                    }
                }

                let query_offset = query_batch_index * PACKAGE_QUERY_BATCH_SIZE;
                for (query_index, package_id, osv_id) in candidates {
                    let local_index = usize::try_from(query_index).map_err(|_| {
                        sqlx::Error::Protocol("invalid package query index".to_owned())
                    })?;
                    let output_index = query_offset + local_index;
                    let query = packages.get(output_index).ok_or_else(|| {
                        sqlx::Error::Protocol("package query index is out of bounds".to_owned())
                    })?;
                    let explicit_versions = versions_by_package.get(&package_id);
                    let ranges = ranges_by_package
                        .get(&package_id)
                        .map(Vec::as_slice)
                        .unwrap_or_default();
                    let matched = if explicit_versions.is_some_and(|versions| {
                        versions.iter().any(|version| {
                            versions_equivalent(&query.ecosystem, version, &query.version)
                        })
                    }) {
                        crate::database::package_eval::VersionMatch {
                            status: "affected".to_owned(),
                            confidence: "high".to_owned(),
                        }
                    } else if explicit_versions.is_some_and(|versions| !versions.is_empty())
                        && ranges.is_empty()
                    {
                        crate::database::package_eval::VersionMatch {
                            status: "not_affected".to_owned(),
                            confidence: "high".to_owned(),
                        }
                    } else {
                        evaluate_version(&query.ecosystem, &query.version, ranges)
                    };
                    if matched.status == "not_affected" {
                        continue;
                    }
                    let affected = AffectedStatus { status: matched.status, confidence: matched.confidence };
                    let fixed_versions = ranges_by_package
                        .get(&package_id)
                        .into_iter()
                        .flatten()
                        .flat_map(|range| range.events.iter())
                        .filter(|(event_type, _)| event_type == "fixed")
                        .map(|(_, version)| version.clone())
                        .collect::<BTreeSet<_>>()
                        .into_iter()
                        .collect::<Vec<_>>();
                    let aliases = aliases_by_osv.get(&osv_id).cloned().unwrap_or_default();
                    let cve_ids = aliases
                        .iter()
                        .filter(|alias| alias.to_ascii_uppercase().starts_with("CVE-"))
                        .cloned()
                        .collect();
                    output[output_index].push(EnrichedFinding {
                        source: "osv".to_owned(), primary_id: osv_id.clone(), cve_ids, aliases, aliases_status: "available".to_owned(), package: query.clone(), affected: affected.clone(), fixed_versions_status: "available".to_owned(), priority_signals: PrioritySignals { known_exploited: false, epss_percentile: None, has_fixed_version: !fixed_versions.is_empty(), affected_confidence: affected.confidence, suggested_priority: "unknown".to_owned(), reasons: Vec::new(), enrichment_status: "not_queried".to_owned() }, fixed_versions, enrichment: FindingEnrichment { kev: None, kev_status: "not_queried".to_owned(), epss: None, epss_status: "not_queried".to_owned() }, evidence: Vec::new(), evidence_status: "not_queried".to_owned()
                    });
                }

                // CVE List supplements OSV for package advisories that have not
                // been mirrored into OSV. package_name is authoritative when it
                // exists; product is the documented fallback for older records.
                let names = super::cve::optional_index_hint(&mut *connection, super::cve::AFFECTED_NAMES_INDEX).await?;
                let cve_statement = cve_package_candidates_sql(&names);
                let cve_candidates: Vec<CvePackageCandidate> = sqlx::query_as(sqlx::AssertSqlSafe(cve_statement))
                .bind(&input_json)
                .fetch_all(&mut *connection)
                .await?;
                for (query_index, cve_id, default_status, raw_json, package_name, product, collection_url) in cve_candidates {
                    let local_index = usize::try_from(query_index).map_err(|_| {
                        sqlx::Error::Protocol("invalid CVE package query index".to_owned())
                    })?;
                    let output_index = query_offset + local_index;
                    let query = packages.get(output_index).ok_or_else(|| {
                        sqlx::Error::Protocol("CVE package query index is out of bounds".to_owned())
                    })?;
                    let identity = cve_package_identity(
                        &query.ecosystem,
                        package_name.as_deref(),
                        product.as_deref(),
                        collection_url.as_deref(),
                    );
                    if identity == CvePackageIdentity::Excluded {
                        continue;
                    }
                    let versions = cve_stored_versions(&raw_json)
                        .map_err(|error| {
                            sqlx::Error::Protocol(format!("failed to parse cve_affected.raw_json for {cve_id}: {error}"))
                        })?
                        .into_iter()
                        .map(|version| CveVersionRange {
                            version: version.version,
                            status: version.status,
                            version_type: version.version_type,
                            less_than: version.less_than,
                            less_than_or_equal: version.less_than_or_equal,
                            changes: version
                                .changes
                                .into_iter()
                                .map(|change| CveVersionChange {
                                    at: change.at,
                                    status: change.status,
                                })
                                .collect(),
                        })
                        .collect::<Vec<_>>();
                    let mut matched = evaluate_cve_version_ranges(
                        &query.ecosystem,
                        &query.version,
                        default_status.as_deref(),
                        &versions,
                    );
                    if identity == CvePackageIdentity::Probable && matched.status == "affected" {
                        matched.confidence = "medium".to_owned();
                    }
                    if identity == CvePackageIdentity::Ambiguous
                        && matched.status != "not_affected"
                    {
                        matched.status = "unknown".to_owned();
                        matched.confidence = "low".to_owned();
                    }
                    if matched.status == "not_affected" {
                        continue;
                    }
                    let fixed_versions = versions
                        .iter()
                        .filter(|version| {
                            version
                                .status
                                .as_deref()
                                .or(default_status.as_deref())
                                .is_none_or(|status| status.eq_ignore_ascii_case("affected"))
                        })
                        // `lessThanOrEqual` names the last affected version and `*` an open or
                        // wildcard bound, so neither identifies a release containing the fix.
                        .filter_map(|version| version.less_than.clone())
                        .filter(|version| !version.contains('*'))
                        .collect::<BTreeSet<_>>()
                        .into_iter()
                        .collect::<Vec<_>>();
                    let has_fixed_version = !fixed_versions.is_empty();
                    let affected = AffectedStatus {
                        status: matched.status,
                        confidence: matched.confidence,
                    };
                    output[output_index].push(EnrichedFinding {
                        source: "cve-list".to_owned(),
                        primary_id: cve_id.clone(),
                        cve_ids: vec![cve_id],
                        aliases: Vec::new(),
                        aliases_status: "not_queried".to_owned(),
                        package: query.clone(),
                        affected: affected.clone(),
                        fixed_versions,
                        fixed_versions_status: "available".to_owned(),
                        enrichment: FindingEnrichment {
                            kev: None,
                            kev_status: "not_queried".to_owned(),
                            epss: None,
                            epss_status: "not_queried".to_owned(),
                        },
                        priority_signals: PrioritySignals {
                            known_exploited: false,
                            epss_percentile: None,
                            has_fixed_version,
                            affected_confidence: affected.confidence,
                            suggested_priority: "unknown".to_owned(),
                            reasons: Vec::new(),
                            enrichment_status: "not_queried".to_owned(),
                        },
                        evidence: Vec::new(),
                        evidence_status: "not_queried".to_owned(),
                    });
                }
            }
            for findings in &mut output {
                *findings = consolidate_package_findings(std::mem::take(findings));
            }
            Ok(output)
        })).await
    }
}

impl SqlxDatabase {
    pub async fn resolve_identifier(
        &self,
        identifier: &str,
    ) -> Result<SqlxIdentifierResolution, sqlx::Error> {
        let identifier = identifier.to_owned();
        self.writer.with_connection(|connection| Box::pin(async move {
            let related: Vec<String> = sqlx::query_scalar("WITH RECURSIVE related(identifier) AS (SELECT identifier FROM vulnerability_identifiers WHERE identifier=? COLLATE NOCASE UNION SELECT edge.to_identifier FROM vulnerability_identifier_edges AS edge JOIN related ON edge.from_identifier=related.identifier WHERE edge.relation_type='alias' UNION SELECT edge.from_identifier FROM vulnerability_identifier_edges AS edge JOIN related ON edge.to_identifier=related.identifier WHERE edge.relation_type='alias') SELECT identifier FROM related ORDER BY identifier")
                .bind(&identifier).fetch_all(&mut *connection).await?;
            let related_cve_ids = related.iter().filter(|value| value.starts_with("CVE-")).cloned().collect();
            let related_osv_ids = related.iter().filter(|value| !value.starts_with("CVE-")).cloned().collect();
            Ok(SqlxIdentifierResolution { identifier, related_cve_ids, related_osv_ids })
        })).await
    }

    /// Returns graph edges connected to a public identifier.
    pub async fn identifier_edges(
        &self,
        identifier: &str,
    ) -> Result<Vec<SqlxIdentifierEdge>, sqlx::Error> {
        let identifier = identifier.to_owned();
        self.writer.with_connection(|connection| Box::pin(async move {
            sqlx::query_as("SELECT from_identifier, to_identifier, relation_type, source, confidence, evidence_json FROM vulnerability_identifier_edges WHERE from_identifier=? COLLATE NOCASE OR to_identifier=? COLLATE NOCASE ORDER BY relation_type, from_identifier, to_identifier, source")
                .bind(&identifier).bind(&identifier).fetch_all(connection).await
        })).await
    }

    /// Finds OSV package candidates and evaluates supported version ranges. A name match alone
    /// remains `unknown` rather than a confirmed vulnerability.
    pub async fn query_osv_package(
        &self,
        ecosystem: &str,
        package_name: &str,
        version: &str,
    ) -> Result<Vec<SqlxPackageFinding>, sqlx::Error> {
        self.query_osv_package_with_purl(ecosystem, package_name, version, None)
            .await
    }

    /// Queries OSV package records by normalized ecosystem/name and, when available, purl.
    /// A purl is an additional locator rather than a replacement for the source package name:
    /// feeds commonly omit it, so exact name matches must remain discoverable.
    pub async fn query_osv_package_with_purl(
        &self,
        ecosystem: &str,
        package_name: &str,
        version: &str,
        purl: Option<&str>,
    ) -> Result<Vec<SqlxPackageFinding>, sqlx::Error> {
        validate_package_query_identity(ecosystem, package_name, purl)?;
        let ecosystem = ecosystem.to_owned();
        let package_name = normalize_package_name(&ecosystem, package_name);
        let version = version.to_owned();
        let purl = purl.map(package_identity_purl);
        self.writer.with_connection(|connection| Box::pin(async move {
            let query = PackageQuery { ecosystem: ecosystem.clone(), package: package_name, version: version.clone(), purl };
            let statement = package_candidates_sql(false);
            let rows: Vec<(i64, i64, String)> = sqlx::query_as(sqlx::AssertSqlSafe(statement))
                .bind(package_queries_json(&[query])?).fetch_all(&mut *connection).await?;
            let packages = rows.into_iter().map(|(_, id, osv_id)| (id, osv_id)).collect::<Vec<_>>();
            let package_ids_json = serde_json::to_string(&packages.iter().map(|(id, _)| id).collect::<Vec<_>>())
                .map_err(|error| sqlx::Error::Protocol(format!("failed to encode OSV package IDs: {error}")))?;
            let osv_ids_json = serde_json::to_string(&packages.iter().map(|(_, id)| id).collect::<BTreeSet<_>>())
                .map_err(|error| sqlx::Error::Protocol(format!("failed to encode OSV IDs: {error}")))?;
            let events: Vec<(i64, i64, String, String, String)> = sqlx::query_as("SELECT range.affected_package_id, range.id, range.range_type, event.event_type, event.value FROM osv_ranges AS range JOIN osv_range_events AS event ON event.range_id=range.id WHERE range.affected_package_id IN (SELECT value FROM json_each(?)) ORDER BY range.affected_package_id, range.id, event.id")
                .bind(&package_ids_json).fetch_all(&mut *connection).await?;
            let mut ranges_by_package = BTreeMap::<i64, Vec<OsvRange>>::new();
            let mut current_range = None;
            for (package_id, range_id, range_type, event_type, value) in events {
                let ranges = ranges_by_package.entry(package_id).or_default();
                if current_range != Some((package_id, range_id)) {
                    current_range = Some((package_id, range_id));
                    ranges.push(OsvRange { range_type, events: Vec::new() });
                }
                ranges.last_mut().expect("range was inserted").events.push((event_type, value));
            }
            let explicit_version_rows: Vec<(i64, String)> = sqlx::query_as("SELECT affected_package_id, version FROM osv_versions WHERE affected_package_id IN (SELECT value FROM json_each(?))")
                .bind(&package_ids_json).fetch_all(&mut *connection).await?;
            let explicit_version_packages = explicit_version_rows
                .iter()
                .map(|(package_id, _)| *package_id)
                .collect::<BTreeSet<_>>();
            let explicit_versions = explicit_version_rows
                .into_iter()
                .filter(|(_, candidate)| versions_equivalent(&ecosystem, candidate, &version))
                .map(|(package_id, _)| package_id)
                .collect::<BTreeSet<_>>();
            let alias_rows: Vec<(String, String)> = sqlx::query_as("SELECT osv_id, alias_id FROM osv_aliases WHERE alias_id LIKE 'CVE-%' AND osv_id IN (SELECT value FROM json_each(?)) ORDER BY osv_id, alias_id")
                .bind(&osv_ids_json).fetch_all(&mut *connection).await?;
            let mut aliases_by_osv = BTreeMap::<String, Vec<String>>::new();
            for (osv_id, alias_id) in alias_rows {
                aliases_by_osv.entry(osv_id).or_default().push(alias_id);
            }
            let mut findings = Vec::with_capacity(packages.len());
            for (package_id, osv_id) in packages {
                let ranges = ranges_by_package.remove(&package_id).unwrap_or_default();
                let matched = if explicit_versions.contains(&package_id) {
                    crate::database::package_eval::VersionMatch {
                        status: "affected".to_owned(),
                        confidence: "high".to_owned(),
                    }
                } else if explicit_version_packages.contains(&package_id) && ranges.is_empty() {
                    crate::database::package_eval::VersionMatch {
                        status: "not_affected".to_owned(),
                        confidence: "high".to_owned(),
                    }
                } else {
                    evaluate_version(&ecosystem, &version, &ranges)
                };
                let cve_ids = aliases_by_osv.get(&osv_id).cloned().unwrap_or_default();
                findings.push(SqlxPackageFinding { osv_id, cve_ids, status: matched.status, confidence: matched.confidence });
            }
            Ok(findings)
        })).await
    }
}

// Separate the name and PURL branches so both can use their complete identity
// index. UNION removes a package that matched both locators without merging inputs.
fn package_candidates_sql(coverage_only: bool) -> String {
    let ecosystem = sql_ecosystem_key("package.ecosystem");
    let name = sql_normalized_package_name("package.package_name", "package.ecosystem");
    let projection = if coverage_only {
        "DISTINCT candidates.query_index"
    } else {
        "candidates.query_index, candidates.id, candidates.osv_id"
    };
    format!(
        "WITH input AS (SELECT CAST(key AS INTEGER) AS query_index, json_extract(value, '$.ecosystem_key') AS ecosystem_key, json_extract(value, '$.package') AS package_name, json_extract(value, '$.purl') AS purl, json_extract(value, '$.purl_base') AS purl_base FROM json_each(?)), candidates AS (SELECT input.query_index, package.id, package.osv_id FROM input CROSS JOIN osv_affected_packages package WHERE {ecosystem}=input.ecosystem_key COLLATE BINARY AND {name}=input.package_name COLLATE BINARY AND (input.purl IS NULL OR package.purl IS NULL OR package.purl=input.purl OR (instr(package.purl, '?')=0 AND instr(package.purl, '#')=0 AND package.purl=input.purl_base)) UNION SELECT input.query_index, package.id, package.osv_id FROM input CROSS JOIN osv_affected_packages package WHERE input.purl IS NOT NULL AND {ecosystem}=input.ecosystem_key COLLATE BINARY AND package.purl=input.purl COLLATE BINARY) SELECT {projection} FROM candidates JOIN osv_advisories advisory ON advisory.osv_id=candidates.osv_id WHERE advisory.withdrawn_at IS NULL ORDER BY candidates.query_index, candidates.osv_id, candidates.id"
    )
}

fn cve_package_candidates_sql(names_hint: &str) -> String {
    let name = sql_normalized_cve_component_name(
        "COALESCE(NULLIF(affected.package_name, ''), affected.product)",
    );
    let input_name = sql_normalized_cve_component_name("json_extract(value, '$.package')");
    // No index stores this CVE normalization. Test membership in the whole input set
    // once per affected name, rather than once per input package. The optional name
    // index covers this scan, so it does not read the wide affected rows.
    // Materialize only matching IDs/names; read large JSON payloads afterwards.
    // Joining back to input preserves duplicate queries and their original order.
    format!(
        "WITH input AS MATERIALIZED (SELECT CAST(key AS INTEGER) AS query_index, {input_name} AS name FROM json_each(?)), candidates AS MATERIALIZED (SELECT affected.id, {name} AS name FROM cve_affected affected{names_hint} WHERE {name} IN (SELECT name FROM input)) SELECT input.query_index, c.cve_id, affected.default_status, affected.raw_json, affected.package_name, affected.product, affected.collection_url FROM candidates JOIN input ON candidates.name=input.name JOIN cve_affected affected ON affected.id=candidates.id JOIN cve c ON c.id=affected.cve_db_id WHERE c.state=0 ORDER BY input.query_index, c.cve_id, affected.id"
    )
}

#[cfg(test)]
mod query_plan_tests {
    use super::*;

    #[tokio::test]
    async fn cve_batch_candidates_preserve_legacy_matches_and_use_set_membership() {
        let db = SqlxDatabase::connect("sqlite::memory:").await.unwrap();
        db.initialize_schema().await.unwrap();
        db.writer.with_connection(|connection| Box::pin(async move {
            sqlx::raw_sql(
                "INSERT INTO cve (id,cve_id,state,published_at,updated_at,serial,title,reference_text,raw_json) VALUES
                 (1,'CVE-2099-1',0,'','',0,'','','{}'),
                 (2,'CVE-2099-2',1,'','',0,'','','{}');
                 INSERT INTO cve_affected (cve_db_id,package_name,product,version_text,raw_json) VALUES
                 (1,'Some_Package','ignored','','[]'),
                 (1,'','some.package','','[]'),
                 (1,NULL,'SOME PACKAGE','','[]'),
                 (1,'other','some-package','','[]'),
                 (1,NULL,NULL,'','[]'),
                 (2,'some-package','rejected','','[]');"
            ).execute(&mut *connection).await?;
            let queries = (0..PACKAGE_QUERY_BATCH_SIZE).map(|index| PackageQuery {
                ecosystem: "PyPI".to_owned(),
                package: if index % 2 == 0 { "some-package" } else { "missing" }.to_owned(),
                version: "1.0".to_owned(), purl: None,
            }).collect::<Vec<_>>();
            let input = package_queries_json(&queries)?;
            let name = sql_normalized_cve_component_name("COALESCE(NULLIF(affected.package_name, ''), affected.product)");
            let input_name = sql_normalized_cve_component_name("input.package_name");
            let legacy = format!("WITH input AS (SELECT CAST(key AS INTEGER) AS query_index, json_extract(value, '$.package') AS package_name FROM json_each(?)) SELECT input.query_index, c.cve_id, affected.default_status, affected.raw_json, affected.package_name, affected.product, affected.collection_url FROM input JOIN cve_affected affected ON {name}={input_name} JOIN cve c ON c.id=affected.cve_db_id WHERE c.state=0 ORDER BY input.query_index,c.cve_id,affected.id");
            let expected: Vec<CvePackageCandidate> = sqlx::query_as(sqlx::AssertSqlSafe(legacy)).bind(&input).fetch_all(&mut *connection).await?;
            let actual: Vec<CvePackageCandidate> = sqlx::query_as(sqlx::AssertSqlSafe(cve_package_candidates_sql(" INDEXED BY idx_cve_affected_names"))).bind(&input).fetch_all(&mut *connection).await?;
            assert_eq!(actual, expected);
            assert_eq!(actual.len(), 300);
            let plan = format!("EXPLAIN QUERY PLAN {}", cve_package_candidates_sql(" INDEXED BY idx_cve_affected_names"));
            let rows = sqlx::query(sqlx::AssertSqlSafe(plan)).bind(&input).fetch_all(&mut *connection).await?;
            let details = rows.iter().map(|row| row.get::<String,_>("detail")).collect::<Vec<_>>().join("\n");
            assert!(details.contains("LIST SUBQUERY"), "{details}");
            assert!(!details.contains("CORRELATED"), "{details}");
            assert!(details.contains("MATERIALIZE candidates"), "{details}");
            assert!(details.contains("SCAN affected USING COVERING INDEX idx_cve_affected_names"), "{details}");
            Ok(())
        })).await.unwrap();
    }

    #[tokio::test]
    async fn package_lookup_seeks_both_identity_indexes() {
        let db = SqlxDatabase::connect("sqlite::memory:").await.unwrap();
        db.initialize_schema().await.unwrap();
        db.writer
            .with_connection(|connection| {
                Box::pin(async move {
                    let query = PackageQuery {
                        ecosystem: "PyPI".to_owned(),
                        package: "example".to_owned(),
                        version: "1.0".to_owned(),
                        purl: Some("pkg:pypi/example".to_owned()),
                    };
                    for coverage in [false, true] {
                        let plan =
                            format!("EXPLAIN QUERY PLAN {}", package_candidates_sql(coverage));
                        let rows = sqlx::query(sqlx::AssertSqlSafe(plan))
                            .bind(package_queries_json(std::slice::from_ref(&query))?)
                            .fetch_all(&mut *connection)
                            .await?;
                        let details = rows
                            .iter()
                            .map(|row| row.get::<String, _>("detail"))
                            .collect::<Vec<_>>()
                            .join("\n");
                        for index in ["idx_osv_package_identity", "idx_osv_package_purl"] {
                            assert!(
                                details.contains(&format!("SEARCH package USING INDEX {index}")),
                                "{details}"
                            );
                        }
                        assert!(!details.contains("SCAN package"), "{details}");
                    }
                    Ok(())
                })
            })
            .await
            .unwrap();
    }
}
