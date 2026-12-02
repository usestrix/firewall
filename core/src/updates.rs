//! Newer releases, as GitHub lists them.

use crate::policies::filters::AGENT;
use rama::error::BoxError;
use rama::http::body::util::BodyExt;
use rama::http::client::EasyHttpWebClient;
use rama::http::header::USER_AGENT;
use rama::http::layer::follow_redirect::FollowRedirect;
use rama::http::service::client::HttpClientExt;
use rama::http::StatusCode;
use rama::rt::blocking::Runtime;
use semver::Version;
use serde::Deserialize;
use std::path::Path;
use std::time::Duration;

pub const CURRENT: &str = env!("CARGO_PKG_VERSION");
const LATEST: &str = "https://api.github.com/repos/usestrix/firewall/releases/latest";
const DOWNLOADS: &str = "https://github.com/usestrix/firewall/releases/download";

#[derive(Deserialize)]
struct Release {
    tag_name: String,
}

/// The latest release's version, when it is newer than this build.
pub fn available() -> Option<String> {
    let body = fetch(LATEST, Duration::from_secs(5)).ok()?;
    let release: Release = serde_json::from_slice(&body).ok()?;
    newer(&release.tag_name, CURRENT)
}

/// The version `tag` names, when it is newer than `current`.
pub fn newer(tag: &str, current: &str) -> Option<String> {
    let version = tag.strip_prefix('v').unwrap_or(tag);
    let is_newer = Version::parse(version).ok()? > Version::parse(current).ok()?;
    is_newer.then(|| version.to_owned())
}

pub fn asset_url(version: &str, asset: &str) -> String {
    format!("{DOWNLOADS}/v{version}/{asset}")
}

pub fn download(url: &str, to: &Path) -> Result<(), BoxError> {
    let body = fetch(url, Duration::from_secs(300))?;
    Ok(std::fs::write(to, body)?)
}

fn fetch(url: &str, timeout: Duration) -> Result<Vec<u8>, BoxError> {
    let get = async {
        let client = FollowRedirect::new(EasyHttpWebClient::default());
        let response = client.get(url).header(USER_AGENT, AGENT).send().await?;
        if response.status() != StatusCode::OK {
            return Err(format!("{url} replied {}", response.status()).into());
        }
        let body = response.into_body().collect().await?;
        Ok(body.to_bytes().to_vec())
    };
    Runtime::try_new()?.block_on(async {
        match tokio::time::timeout(timeout, get).await {
            Ok(fetched) => fetched,
            Err(_) => Err(format!("{url} timed out").into()),
        }
    })
}
