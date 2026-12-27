use super::catalog::{self, CatalogDownload};
use std::path::Path;

pub const CAPEC_CATALOG_URL: &str = "https://capec.mitre.org/data/xml/capec_latest.xml";
pub const CAPEC_CATALOG_FILENAME: &str = "capec_latest.xml";

#[derive(Clone, Debug)]
pub struct CapecCatalogFile {
    pub name: String,
    pub url: String,
}

pub type CapecCatalogDownload = CatalogDownload;

impl Default for CapecCatalogFile {
    fn default() -> Self {
        Self {
            name: CAPEC_CATALOG_FILENAME.to_owned(),
            url: CAPEC_CATALOG_URL.to_owned(),
        }
    }
}

impl CapecCatalogFile {
    pub async fn download_if_changed_as(
        &self,
        path: impl AsRef<Path>,
        etag: Option<&str>,
        last_modified: Option<&str>,
    ) -> Result<CapecCatalogDownload, Box<dyn std::error::Error + Send + Sync>> {
        catalog::download_if_changed(&self.url, path.as_ref(), etag, last_modified).await
    }
}
