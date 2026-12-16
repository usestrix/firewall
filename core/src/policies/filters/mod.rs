pub mod age;
pub mod denylist;
pub mod osv;

use super::registries::{Package, Registry};
use crate::config::PackageEntry;
use crate::Firewall;
use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;

/// Some registry APIs turn away requests without a user agent.
pub(crate) const AGENT: &str = "strix-firewall";

pub type VerdictFuture<'a> = Pin<Box<dyn Future<Output = Verdict> + Send + 'a>>;

/// `Unknown` means the filter could not check the package.
pub enum Verdict {
    Allow,
    Deny(String),
    Unknown(String),
}

pub trait Filter: Send + Sync {
    fn name(&self) -> &'static str;
    fn check<'a>(&'a self, registry: &'static Registry, pkg: &'a Package) -> VerdictFuture<'a>;
}

/// Asks every filter. A `Deny` wins; failing that, the first filter that could not tell.
/// A blocked package is denied outright. An allowed one skips only the age check, so malware is never let through.
pub async fn consult(
    firewall: &Firewall,
    registry: &'static Registry,
    pkg: &Package,
    pid: Option<i32>,
) -> Option<(&'static str, Verdict)> {
    if let Some(entry) = listed(&firewall.config.block, registry, pkg) {
        let reason = match &entry.reason {
            Some(reason) => format!("is blocked: {reason}"),
            None => "is blocked".to_owned(),
        };
        return Some(("block", Verdict::Deny(reason)));
    }
    let lifted = listed(&firewall.config.allow, registry, pkg).is_some()
        || firewall.in_allow_window(pid)
        || firewall.age_check_lifted(registry.eco, |entry| matches(registry, pkg, entry));
    let mut unsure = None;
    for filter in firewall.filters() {
        if lifted && filter.name() == "age" {
            continue;
        }
        match filter.check(registry, pkg).await {
            Verdict::Allow => continue,
            // An age hold can be allowed, so it must not stand in for a check that could not finish.
            Verdict::Deny(_)
                if filter.name() == "age" && unsure.is_some() && !firewall.config.fail_open =>
            {
                break
            }
            Verdict::Deny(reason) => return Some((filter.name(), Verdict::Deny(reason))),
            unknown if unsure.is_none() => unsure = Some((filter.name(), unknown)),
            _ => continue,
        }
    }
    unsure
}

fn listed<'a>(
    list: &'a HashMap<String, Vec<PackageEntry>>,
    registry: &Registry,
    pkg: &Package,
) -> Option<&'a PackageEntry> {
    list.get(registry.eco)?.iter().find(|entry| matches(registry, pkg, entry))
}

fn matches(registry: &Registry, pkg: &Package, entry: &PackageEntry) -> bool {
    let name_matches = match registry.normalize {
        Some(normalize) => normalize(&entry.name) == pkg.name,
        None => entry.name == pkg.name,
    };
    // Go writes a leading v that the parsed version drops, and PEP 440 ignores one.
    let version = entry.version.as_deref().map(|v| v.strip_prefix('v').unwrap_or(v));
    name_matches && (version.is_none() || version == pkg.version.as_deref())
}
