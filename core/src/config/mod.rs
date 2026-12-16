use crate::policies::registries::{host_of, BUILT_IN};
use directories::ProjectDirs;
use rama::net::uri::Uri;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::io::{Error, ErrorKind};
use std::num::{NonZeroU16, NonZeroU64};
use std::path::{Path, PathBuf};

pub const DEFAULT_PORT: u16 = 8080;

const SETTINGS: [&str; 5] =
    ["min_age_hours", "allow_window_minutes", "fail_open", "telemetry", "api_url"];

#[derive(Debug, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct FirewallConfig {
    pub port: NonZeroU16,
    /// Allow a package when a filter could not check it.
    pub fail_open: bool,
    /// 0 turns the age check off.
    pub min_age_hours: u64,
    /// Allowing a held package lets the rest through for this long. 0 turns that off.
    pub allow_window_minutes: u64,
    pub denylist: DenylistSource,
    /// Packages exempt from the age check, by ecosystem: `{"npm": [{"name": "left-pad"}]}`.
    pub allow: HashMap<String, Vec<PackageEntry>>,
    /// Packages always blocked, even if allowed, by ecosystem: `{"npm": [{"name": "event-stream"}]}`.
    pub block: HashMap<String, Vec<PackageEntry>>,
    pub telemetry: bool,
    /// Mirrors laid out like a built-in registry, by its name: `{"npm": ["https://npm.example.com/"]}`.
    pub registries: HashMap<String, Vec<String>>,
    /// A Strix API key, which applies the organization's settings and blocks from the Strix app.
    pub api_key: Option<String>,
    /// The key's organization, saved at sign-in to show in the settings window.
    pub organization: Option<String>,
    pub api_url: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PackageEntry {
    pub name: String,
    /// Every version when absent.
    pub version: Option<String>,
    /// Shown when the package is blocked.
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct DenylistSource {
    /// One file per ecosystem lives under here, named the way OSV names it, in lowercase.
    pub base: String,
    /// Polled for a new commit, which re-fetches every list in use.
    pub revision: String,
    pub poll_secs: NonZeroU64,
}

impl Default for FirewallConfig {
    fn default() -> Self {
        FirewallConfig {
            port: NonZeroU16::new(DEFAULT_PORT).unwrap(),
            fail_open: true,
            min_age_hours: 24,
            allow_window_minutes: 5,
            denylist: DenylistSource::default(),
            allow: HashMap::new(),
            block: HashMap::new(),
            telemetry: true,
            registries: HashMap::new(),
            api_key: None,
            organization: None,
            api_url: "https://app.strix.ai/api/v1".into(),
        }
    }
}

impl Default for DenylistSource {
    fn default() -> Self {
        DenylistSource {
            base: "https://raw.githubusercontent.com/usestrix/firewall-blocklist/main".into(),
            revision: "https://api.github.com/repos/usestrix/firewall-blocklist/commits/main"
                .into(),
            poll_secs: NonZeroU64::new(10).unwrap(),
        }
    }
}

impl FirewallConfig {
    pub fn load() -> std::io::Result<Self> {
        let mut paths: Vec<PathBuf> = path().into_iter().collect();
        paths.extend(crate::os::system_config());
        Self::load_from(&paths)
    }

    /// Later files win key by key, but lists add up.
    /// A bad file is an error, so the policy is never quietly relaxed.
    pub fn load_from(paths: &[PathBuf]) -> std::io::Result<Self> {
        let mut merged = Map::new();
        for path in paths {
            let text = match std::fs::read_to_string(path) {
                Ok(text) => text,
                Err(e) if e.kind() == ErrorKind::NotFound => continue,
                Err(e) => return Err(Error::new(e.kind(), format!("{}: {e}", path.display()))),
            };
            let invalid =
                |e| Error::new(ErrorKind::InvalidData, format!("{}: {e}", path.display()));
            let layer: Value = serde_json::from_str(&text).map_err(invalid)?;
            let config = FirewallConfig::deserialize(&layer).map_err(invalid)?;
            check(&config).map_err(|e| {
                Error::new(ErrorKind::InvalidData, format!("{}: {e}", path.display()))
            })?;
            let Value::Object(layer) = layer else {
                unreachable!("a config parses only from an object");
            };
            merge(&mut merged, layer);
        }
        Ok(serde_json::from_value(Value::Object(merged)).expect("each layer parsed on its own"))
    }

    /// `layer` wins key by key, but lists add up.
    pub fn with_layer(&self, layer: Map<String, Value>) -> Result<Self, String> {
        let mut merged = serde_json::to_value(self).expect("a config serializes");
        merge(merged.as_object_mut().expect("a config is an object"), layer);
        let config = Self::deserialize(merged).map_err(|e| e.to_string())?;
        check(&config)?;
        Ok(config)
    }

    /// What the settings window edits.
    pub fn settings(&self) -> Map<String, Value> {
        let Ok(Value::Object(mut settings)) = serde_json::to_value(self) else {
            unreachable!("a config serializes to an object");
        };
        settings.retain(|key, _| SETTINGS.contains(&key.as_str()));
        settings
    }

    pub fn local_url(&self, path: &str) -> String {
        crate::local_url(self.port.get(), path)
    }
}

pub fn path() -> Option<PathBuf> {
    let dirs = ProjectDirs::from("com", "usestrix", "firewall")?;
    Some(dirs.config_dir().join("config.json"))
}

fn merge(base: &mut Map<String, Value>, top: Map<String, Value>) {
    for (key, value) in top {
        match (base.get_mut(&key), value) {
            (Some(Value::Object(base)), Value::Object(top)) => merge(base, top),
            (Some(Value::Array(base)), Value::Array(top)) => base.extend(top),
            (_, value) => {
                base.insert(key, value);
            }
        }
    }
}

/// Adds an `allow` entry to the file, leaving the rest of it as written.
pub fn allow(path: &Path, eco: &str, name: &str, version: &str) -> std::io::Result<()> {
    edit(path, |config| {
        let entry = json!({ "name": name, "version": version });
        let entries = &mut config["allow"][eco];
        if entries.is_null() {
            *entries = Value::Array(Vec::new());
        }
        let Some(entries) = entries.as_array_mut() else {
            return Err(format!("allow.{eco} is not a list"));
        };
        if !entries.contains(&entry) {
            entries.push(entry);
        }
        Ok(())
    })
}

/// Sets `api_key` and its `organization` in the file, leaving the rest of it as written.
pub fn set_api_key(path: &Path, key: &str, organization: &str) -> std::io::Result<()> {
    edit(path, |config| {
        config["api_key"] = key.into();
        config["organization"] = organization.into();
        Ok(())
    })
}

/// Sets what the settings window edits, from its JSON, leaving the rest of the file as written.
/// `managed` settings are the organization's, so they are left alone too.
pub fn set_settings(path: &Path, settings: &str, managed: &[String]) -> std::io::Result<()> {
    edit(path, |config| {
        let settings: Map<String, Value> =
            serde_json::from_str(settings).map_err(|e| e.to_string())?;
        for (key, value) in settings {
            if !SETTINGS.contains(&key.as_str()) {
                return Err(format!("{key} is not a setting"));
            }
            if !managed.contains(&key) {
                config[key] = value;
            }
        }
        let edited = FirewallConfig::deserialize(&*config).map_err(|e| e.to_string())?;
        // The API key is sent there.
        if parse_url(&edited.api_url, &["https"]).is_none() {
            return Err(format!("{:?} is not an https URL", edited.api_url));
        }
        check(&edited)
    })
}

/// Removes `api_key` from the file, as a key is only good for the server that issued it.
pub fn clear_api_key(path: &Path) -> std::io::Result<()> {
    edit(path, |config| {
        let config = config.as_object_mut().expect("edit checked it");
        config.remove("api_key");
        config.remove("organization");
        Ok(())
    })
}

fn edit(path: &Path, change: impl FnOnce(&mut Value) -> Result<(), String>) -> std::io::Result<()> {
    let invalid =
        |e: String| Error::new(ErrorKind::InvalidData, format!("{}: {e}", path.display()));
    let mut config = match std::fs::read_to_string(path) {
        Ok(text) => serde_json::from_str(&text).map_err(|e| invalid(e.to_string()))?,
        Err(e) if e.kind() == ErrorKind::NotFound => json!({}),
        Err(e) => return Err(e),
    };
    if !config.is_object() {
        return Err(invalid("not an object".into()));
    }
    change(&mut config).map_err(invalid)?;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::write(path, serde_json::to_string_pretty(&config)?)
}

/// What serde's types cannot say.
fn check(config: &FirewallConfig) -> Result<(), String> {
    // `Duration::hours` panics past this.
    if config.min_age_hours > time::Duration::MAX.whole_hours() as u64 {
        return Err(format!("{} hours is too long", config.min_age_hours));
    }
    for (list, entries) in [("allow", &config.allow), ("block", &config.block)] {
        for eco in entries.keys() {
            if !BUILT_IN.iter().any(|r| r.eco == eco) {
                return Err(format!("unknown ecosystem {eco:?} in {list}"));
            }
        }
    }
    for url in [&config.denylist.base, &config.denylist.revision, &config.api_url] {
        if parse_url(url, &["http", "https"]).is_none() {
            return Err(format!("{url:?} is not an http(s) URL"));
        }
    }
    for (name, mirrors) in &config.registries {
        if !BUILT_IN.iter().any(|r| r.name() == name) {
            return Err(format!("no built-in registry is named {name}"));
        }
        if let Some(url) = mirrors.iter().find(|url| !is_mirror(url)) {
            return Err(format!("{url}: a mirror is an https:// URL ending in /"));
        }
    }
    Ok(())
}

/// No port or userinfo, as `host_of` is what gets intercepted.
fn is_mirror(url: &str) -> bool {
    let Some(uri) = parse_url(url, &["https"]) else { return false };
    let bare_host = uri.host_str().is_some_and(|host| host == host_of(url));
    bare_host && uri.query().is_none() && uri.fragment().is_none() && url.ends_with('/')
}

fn parse_url(url: &str, schemes: &[&str]) -> Option<Uri> {
    let uri = Uri::parse(url).ok()?;
    let has_host = uri.host_str().is_some_and(|host| !host.is_empty());
    (has_host && schemes.contains(&uri.scheme_str()?)).then_some(uri)
}
