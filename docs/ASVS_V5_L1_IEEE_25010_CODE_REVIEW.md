# ASVS v5 Level 1 / ISO/IEC 25010 Code Review

Review date: 2026-07-11  
Scope: Rust workspace source code, with emphasis on CLI/MCP input boundaries,
remote data ingestion, local archive processing, database access, and error
reporting. `target/` and generated artifacts were excluded. This is a focused
source review, not a penetration test or a substitute for dependency scanning.

`IEEE 25010` is commonly referred to as ISO/IEC 25010; the quality-model
criteria used here are its security, reliability, performance efficiency, and
maintainability characteristics.

## Findings and remediation

| ID | Severity | ASVS v5 L1 / 25010 | Finding | Status |
| --- | --- | --- | --- | --- |
| ASVS-01 | High | L1 untrusted-file handling; Security, Reliability, Performance efficiency | A locally supplied CVE ZIP could contain an extremely large JSON entry. The previous implementation allocated and read the entire entry without an application limit, allowing memory exhaustion. | Fixed |
| ASVS-02 | High | L1 untrusted-file handling; Security, Reliability, Performance efficiency | A one-entry nested ZIP was copied to disk based on unbounded archive metadata. A malicious archive could cause excessive temporary-storage consumption. | Fixed |
| ASVS-03 | Medium | L1 error handling and sensitive-data protection; Security, Maintainability | CLI and MCP connection errors and progress messages embedded the unredacted `--db-url` / `QANVULI_DB_URL`. A URL with credentials could therefore be exposed in terminal logs, CI logs, or an MCP error response. | Fixed |

## Changes made

- Limit each CVE JSON entry read from an archive to 16 MiB and fail safely if
  the limit is exceeded.
- Reject nested archive entries larger than 2 GiB before allocating temporary
  storage or copying their contents.
- Add `redact_database_url` and use it in command and MCP connection messages;
  embedded username/password values become `REDACTED`.
- Add focused unit tests for oversized archive input and database URL
  credential redaction.

## Review notes

- Remote sources use HTTPS and `reqwest` status validation. Integrity of
  downloaded vulnerability feeds still depends on the upstream transport and
  publisher; the reviewed download flow does not verify detached checksums or
  signatures. No detached integrity metadata is currently identified in the
  application interface, so this is recorded as an architectural follow-up
  rather than an unsafe local change.
- Authentication, authorization, browser session, and HTML output controls
  are not applicable to this local CLI / stdio-MCP architecture. MCP should be
  run only in a trusted local process context because it can update the local
  database.
- Query code uses the database layer rather than constructing shell commands;
  no command-injection sink was identified in the reviewed paths.

## Verification

Run after the changes:

```bash
cargo fmt --check
cargo test -p qanvuli-utils -p qanvuli-app-commands -p qanvuli-app-mcp
```

## ISO/IEC 9126 and readability follow-up (2026-07-11)

The following review applies ISO/IEC 9126 quality characteristics to the local
CLI/MCP application. The common name "IEEE 9126" is used here in the request;
the software-product-quality standard is ISO/IEC 9126.

| ID | Severity | 9126 characteristic / readability | Finding | Status |
| --- | --- | --- | --- | --- |
| ISO9126-01 | Medium | Functionality—suitability and correctness | SBOM findings were keyed only by package name and vulnerability ID. Findings for two versions of the same package could be merged, causing one version to be omitted or reported with the wrong version. | Fixed |
| ISO9126-02 | Medium | Functionality—correctness; readability | The hand-written PURL percent decoder converted bytes directly to Unicode scalar values. UTF-8-encoded non-ASCII package names were decoded as mojibake, preventing a correct OSV package lookup. | Fixed |

### Changes made

- Include package version in the CVE finding key and both version and matched
  PURL in the OSV finding key.
- Replace the byte-to-character decoder with a UTF-8-aware percent decoder;
  malformed encodings are retained unchanged instead of being corrupted.
- Use typed tuple keys and document the helpers, making the identity rules
  explicit and avoiding delimiter-based key collisions.
- Add tests for version-distinct keys, UTF-8 PURL decoding, and malformed
  percent-encoding.

### Assessment notes

- The command layer has clear command-specific modules and `Result`-based
  error propagation; the workspace passes Clippy with warnings denied.
- Reliability and efficiency remain dominated by the intentionally large CVE
  and OSV import workflows. Their batch-oriented implementation and the ZIP
  limits documented above are appropriate controls for this architecture.
