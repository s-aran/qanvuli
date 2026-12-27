use super::catalog::{self, CatalogDownload};
use std::path::{Path, PathBuf};

pub const CWE_CATALOG_URL: &str = "https://cwe.mitre.org/data/xml/cwec_latest.xml.zip";
pub const CWE_CATALOG_FILENAME: &str = "cwec_latest.xml.zip";

#[derive(Debug, Clone)]
pub struct CweCatalogFile {
    pub name: String,
    pub url: String,
}

pub type CweCatalogDownload = CatalogDownload;

impl Default for CweCatalogFile {
    fn default() -> Self {
        Self {
            name: CWE_CATALOG_FILENAME.to_owned(),
            url: CWE_CATALOG_URL.to_owned(),
        }
    }
}

impl CweCatalogFile {
    pub async fn download_if_changed(
        &self,
        etag: Option<&str>,
        last_modified: Option<&str>,
    ) -> Result<CweCatalogDownload, Box<dyn std::error::Error + Send + Sync>> {
        self.download_if_changed_to(PathBuf::from(&self.name), etag, last_modified)
            .await
    }

    pub async fn download_if_changed_to(
        &self,
        path: impl AsRef<Path>,
        etag: Option<&str>,
        last_modified: Option<&str>,
    ) -> Result<CweCatalogDownload, Box<dyn std::error::Error + Send + Sync>> {
        catalog::download_if_changed(&self.url, path.as_ref(), etag, last_modified).await
    }

    pub async fn download_to(
        &self,
        path: impl AsRef<Path>,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        self.download_if_changed_to(path, None, None)
            .await
            .map(|_| ())
    }

    pub async fn download_to_default_path(
        &self,
    ) -> Result<PathBuf, Box<dyn std::error::Error + Send + Sync>> {
        let path = PathBuf::from(&self.name);
        if path.is_file() {
            return Ok(path);
        }
        self.download_to(&path).await?;
        Ok(path)
    }
}
