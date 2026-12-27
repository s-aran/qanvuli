//! Conditional download shared by the MITRE catalog providers.

use std::io::Write;
use std::path::{Path, PathBuf};

type DownloadError = Box<dyn std::error::Error + Send + Sync>;

/// Result of a conditional catalog request. `path` is `None` when the server reported that the
/// catalog has not changed.
#[derive(Clone, Debug)]
pub struct CatalogDownload {
    pub path: Option<PathBuf>,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
}

pub(super) async fn download_if_changed(
    url: &str,
    path: &Path,
    etag: Option<&str>,
    last_modified: Option<&str>,
) -> Result<CatalogDownload, DownloadError> {
    let mut request = qanvuli_utils::http::client().get(url);
    if let Some(etag) = etag {
        request = request.header(reqwest::header::IF_NONE_MATCH, etag);
    }
    if let Some(last_modified) = last_modified {
        request = request.header(reqwest::header::IF_MODIFIED_SINCE, last_modified);
    }

    let response = request.send().await?;
    if response.status() == reqwest::StatusCode::NOT_MODIFIED {
        return Ok(CatalogDownload {
            path: None,
            etag: etag.map(ToOwned::to_owned),
            last_modified: last_modified.map(ToOwned::to_owned),
        });
    }

    let mut response = response.error_for_status()?;
    let etag = header(&response, reqwest::header::ETAG);
    let last_modified = header(&response, reqwest::header::LAST_MODIFIED);
    if let Err(error) = write_response(&mut response, path).await {
        let _ = std::fs::remove_file(path);
        return Err(error);
    }
    Ok(CatalogDownload {
        path: Some(path.to_path_buf()),
        etag,
        last_modified,
    })
}

fn header(response: &reqwest::Response, name: reqwest::header::HeaderName) -> Option<String> {
    response
        .headers()
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(ToOwned::to_owned)
}

async fn write_response(
    response: &mut reqwest::Response,
    path: &Path,
) -> Result<(), DownloadError> {
    let mut file = std::fs::File::create(path)?;
    while let Some(chunk) = response.chunk().await? {
        file.write_all(&chunk)?;
    }
    file.flush()?;
    Ok(())
}
