use crate::config::FirewallConfig;
use crate::policies::filters::AGENT;
use crate::policies::Package;
use rama::http::client::EasyHttpWebClient;
use rama::http::header::{AUTHORIZATION, CONTENT_TYPE, USER_AGENT};
use rama::http::service::client::HttpClientExt;
use rama::http::{BodyExtractExt, StatusCode};
use rama::rt::blocking::Runtime;
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use tracing::{info, warn};

const TIMEOUT: Duration = Duration::from_secs(5);
const BATCH: Duration = Duration::from_secs(10);
/// The most events the Strix app takes in one request.
const BATCH_MAX: usize = 100;

/// The API URL and key that blocks are reported to.
static REPORT_TO: Mutex<Option<(String, String)>> = Mutex::new(None);

/// Allowed installs not yet reported.
static ALLOWED: Mutex<Vec<Value>> = Mutex::new(Vec::new());

/// The organization's name, and the settings it set, which the settings window cannot change.
static ORGANIZATION: Mutex<(Option<String>, Vec<String>)> = Mutex::new((None, Vec::new()));

/// Strix refused the key on the last request, as it does once the sign-in expires.
static EXPIRED: AtomicBool = AtomicBool::new(false);

pub fn expired() -> bool {
    EXPIRED.load(Ordering::Relaxed)
}

pub fn organization() -> (Option<String>, Vec<String>) {
    ORGANIZATION.lock().unwrap().clone()
}

/// The organization's settings layer over the config file's; a `null` keeps the file's value.
/// Fetched once, so a change applies on restart.
pub fn with_settings(config: FirewallConfig) -> FirewallConfig {
    let Some(key) = &config.api_key else { return config };
    // Its own thread, as callers may already be inside a runtime.
    let fetched = std::thread::scope(|scope| {
        let fetch = || {
            let runtime = Runtime::try_new().map_err(|e| e.to_string())?;
            runtime.block_on(async {
                let settings: Map<String, Value> =
                    get(&config.api_url, key, "firewall/settings").await?;
                let name = get::<Value>(&config.api_url, key, "firewall/organization")
                    .await
                    .inspect_err(|error| warn!(%error, "the organization's name is unavailable"))
                    .ok()
                    .and_then(|organization| Some(organization["name"].as_str()?.to_owned()));
                Ok::<_, String>((settings, name))
            })
        };
        scope.spawn(fetch).join().unwrap_or_else(|_| Err("the fetch panicked".into()))
    });
    let merged = fetched.and_then(|(mut settings, name)| {
        settings.retain(|_, value| !value.is_null());
        let managed = settings.keys().cloned().collect();
        let merged = config.with_layer(settings)?;
        *ORGANIZATION.lock().unwrap() = (name, managed);
        Ok(merged)
    });
    match merged {
        Ok(merged) => {
            info!("organization settings applied");
            merged
        }
        Err(error) => {
            warn!(%error, "organization settings unavailable, using the config file's");
            config
        }
    }
}

/// Blocks are reported only with an `api_key`.
pub fn report_to(config: &FirewallConfig) {
    *REPORT_TO.lock().unwrap() = config.api_key.clone().map(|key| (config.api_url.clone(), key));
}

/// Tells the Strix app, so the organization's admins see what was blocked.
pub fn blocked(eco: &str, pkg: &Package, filter: &str, reason: &str) {
    let Some((api_url, key)) = REPORT_TO.lock().unwrap().clone() else { return };
    let mut event = event(eco, pkg, filter);
    event["reason"] = reason.into();
    let body = json!({ "events": [event] }).to_string();
    tokio::spawn(async move {
        if let Err(error) = post(&api_url, &key, "firewall/events", body).await {
            warn!(%error, "could not report a block to the Strix app");
        }
    });
}

/// Tells the Strix app, so the organization's admins see what was installed.
/// Reported together after `BATCH`, as one install fetches many packages.
pub fn allowed(eco: &str, pkg: &Package, path: &str) {
    // An index lookup names no version, and these fetch a version's metadata, not the package.
    let lookup = [".info", ".mod", ".whl.metadata"].iter().any(|end| path.ends_with(end));
    if pkg.version.is_none() || lookup || REPORT_TO.lock().unwrap().is_none() {
        return;
    }
    let event = event(eco, pkg, "allow");
    let mut pending = ALLOWED.lock().unwrap();
    // Installs retry.
    let same = |e: &Value| ["ecosystem", "name", "version"].iter().all(|k| e[k] == event[k]);
    if pending.iter().any(same) {
        return;
    }
    pending.push(event);
    if pending.len() == 1 {
        tokio::spawn(async {
            tokio::time::sleep(BATCH).await;
            send_allowed().await;
        });
    }
}

/// Reports the allowed installs still waiting, before the process exits.
pub fn flush() {
    if ALLOWED.lock().unwrap().is_empty() {
        return;
    }
    match Runtime::try_new() {
        Ok(runtime) => runtime.block_on(send_allowed()),
        Err(error) => warn!(%error, "could not report installs to the Strix app"),
    }
}

async fn send_allowed() {
    let Some((api_url, key)) = REPORT_TO.lock().unwrap().clone() else { return };
    let events = std::mem::take(&mut *ALLOWED.lock().unwrap());
    for batch in events.chunks(BATCH_MAX) {
        let body = json!({ "events": batch }).to_string();
        if let Err(error) = post(&api_url, &key, "firewall/events", body).await {
            warn!(%error, "could not report installs to the Strix app");
        }
    }
}

fn event(eco: &str, pkg: &Package, filter: &str) -> Value {
    json!({
        "ecosystem": eco,
        "name": pkg.name,
        "version": pkg.version,
        "filter": filter,
        "occurred_at": OffsetDateTime::now_utc().format(&Rfc3339).ok(),
    })
}

/// A browser sign-in that Strix is waiting for someone to approve.
#[derive(Deserialize)]
pub struct SignIn {
    device_code: String,
    /// The page to open for the user.
    pub verification_uri_complete: String,
    /// Shown to the user, who confirms the same code on that page.
    pub user_code: String,
    interval: u64,
    expires_in: u64,
}

pub async fn sign_in(api_url: &str) -> Result<SignIn, String> {
    let reply = post_unsigned(api_url, "cli/login", "{}".into()).await?;
    serde_json::from_value(reply).map_err(|e| format!("Strix did not start a sign-in: {e}"))
}

/// An approved sign-in, waiting for which of the user's organizations to report to.
#[derive(Deserialize)]
pub struct Approval {
    selection_token: String,
    /// Each has an `id` and a `name`.
    pub organizations: Vec<Value>,
}

/// Waits for the approval.
/// `device_id` and `device_name` tell the organization's admins which device reported a block.
pub async fn approval(
    api_url: &str,
    sign_in: SignIn,
    device_id: &str,
    device_name: &str,
) -> Result<Approval, String> {
    let body = json!({
        "device_code": sign_in.device_code,
        "client": "firewall",
        "client_instance_id": device_id,
        "device_name": device_name,
        "interactive": true,
    })
    .to_string();
    let deadline = Instant::now() + Duration::from_secs(sign_in.expires_in);
    while Instant::now() < deadline {
        tokio::time::sleep(Duration::from_secs(sign_in.interval)).await;
        let reply = post_unsigned(api_url, "cli/login/poll", body.clone()).await?;
        if reply["selection_token"].is_string() {
            return serde_json::from_value(reply).map_err(|e| e.to_string());
        }
        if !matches!(reply["error"].as_str(), Some("authorization_pending" | "slow_down")) {
            return Err(reply["detail"].as_str().unwrap_or("Strix refused the sign-in").to_owned());
        }
    }
    Err("nobody approved the sign-in in time".into())
}

/// The key can only read firewall settings and report blocks.
pub async fn key(api_url: &str, approval: &Approval, organization: &str) -> Result<String, String> {
    let body =
        json!({ "selection_token": approval.selection_token, "organization_id": organization });
    let reply = post_unsigned(api_url, "cli/login/complete", body.to_string()).await?;
    match reply["api_token"].as_str() {
        Some(key) => Ok(key.to_owned()),
        None => Err(reply["detail"].as_str().unwrap_or("Strix refused the sign-in").to_owned()),
    }
}

async fn get<T: DeserializeOwned>(api_url: &str, key: &str, path: &str) -> Result<T, String> {
    let url = format!("{}/{path}", api_url.trim_end_matches('/'));
    let client = EasyHttpWebClient::default();
    let request =
        client.get(&url).header(USER_AGENT, AGENT).header(AUTHORIZATION, format!("Bearer {key}"));
    let response = tokio::time::timeout(TIMEOUT, request.send())
        .await
        .map_err(|_| format!("{url} timed out"))?
        .map_err(|e| e.to_string())?;
    EXPIRED.store(response.status() == StatusCode::UNAUTHORIZED, Ordering::Relaxed);
    if response.status() != StatusCode::OK {
        return Err(format!("{url} replied {}", response.status()));
    }
    let text = response.try_into_string().await.map_err(|e| e.to_string())?;
    serde_json::from_str(&text).map_err(|e| format!("{url} sent unreadable JSON: {e}"))
}

async fn post(api_url: &str, key: &str, path: &str, body: String) -> Result<(), String> {
    let url = format!("{}/{path}", api_url.trim_end_matches('/'));
    let client = EasyHttpWebClient::default();
    let request = client
        .post(&url)
        .header(USER_AGENT, AGENT)
        .header(AUTHORIZATION, format!("Bearer {key}"))
        .header(CONTENT_TYPE, "application/json")
        .body(body);
    let response = tokio::time::timeout(TIMEOUT, request.send())
        .await
        .map_err(|_| format!("{url} timed out"))?
        .map_err(|e| e.to_string())?;
    EXPIRED.store(response.status() == StatusCode::UNAUTHORIZED, Ordering::Relaxed);
    if !response.status().is_success() {
        return Err(format!("{url} replied {}", response.status()));
    }
    Ok(())
}

/// Sign-in has no key yet, and a pending approval is a 400 with a JSON body.
async fn post_unsigned(api_url: &str, path: &str, body: String) -> Result<Value, String> {
    let url = format!("{}/{path}", api_url.trim_end_matches('/'));
    let client = EasyHttpWebClient::default();
    let request = client
        .post(&url)
        .header(USER_AGENT, AGENT)
        .header(CONTENT_TYPE, "application/json")
        .body(body);
    let response = tokio::time::timeout(TIMEOUT, request.send())
        .await
        .map_err(|_| format!("{url} timed out"))?
        .map_err(|e| e.to_string())?;
    let text = response.try_into_string().await.map_err(|e| e.to_string())?;
    serde_json::from_str(&text).map_err(|e| format!("{url} sent unreadable JSON: {e}"))
}
