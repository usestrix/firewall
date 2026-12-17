use crate::config::{self, PackageEntry};
use crate::policies::Package;
use crate::Firewall;
use rama::error::BoxError;
use serde::Serialize;
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tokio::sync::watch;

/// So blocks can't pile up while no app collects them.
const KEPT: usize = 50;
/// Under pip's, pipenv's and pdm's 15 s read timeout, the shortest of the supported managers.
const HOLD: Duration = Duration::from_secs(10);
/// Only hold while an app is asking for blocks, so someone can answer.
const WATCHED: Duration = Duration::from_secs(2);
/// For a minute, so the rest of that install can fetch it too.
const ONCE: Duration = Duration::from_secs(60);

#[derive(Clone, Serialize)]
pub struct BlockedPackage {
    pub id: u64,
    pub eco: &'static str,
    pub name: String,
    pub version: Option<String>,
    pub filter: &'static str,
    pub reason: String,
    /// `allow_window_minutes`, for the allow button's label.
    pub allow_minutes: u64,
    #[serde(skip)]
    pid: Option<i32>,
}

struct Blocks {
    last_id: u64,
    unsent: Vec<BlockedPackage>,
    /// Age holds, the only blocks that can be allowed, each with what wakes its waiting downloads.
    held: Vec<(BlockedPackage, watch::Sender<bool>)>,
    polled: Option<Instant>,
}

static BLOCKS: Mutex<Blocks> =
    Mutex::new(Blocks { last_id: 0, unsent: Vec::new(), held: Vec::new(), polled: None });

/// Records a block and holds a new package's download for up to `HOLD`. Returns whether it was allowed.
pub async fn block(
    eco: &'static str,
    pkg: &Package,
    filter: &'static str,
    reason: &str,
    pid: Option<i32>,
) -> bool {
    let Some(mut answer) = record(eco, pkg, filter, reason, pid) else {
        return false;
    };
    let allowed = tokio::time::timeout(HOLD, answer.wait_for(|allowed| *allowed)).await;
    matches!(allowed, Ok(Ok(_)))
}

/// The app's requests: `blocks`, `allow <id>`, `allow-once <id>`, `released <id>` or `allow-window`.
/// An allow replies `late` if the download had stopped waiting.
pub fn answer(firewall: &Firewall, config: &Path, request: &str) -> String {
    if request == "blocks" {
        return serde_json::to_string(&take(firewall.config.allow_window_minutes))
            .expect("blocks serialize");
    }
    if request == "allow-window" {
        open_allow_window(firewall, None, ONCE);
        return "ok".to_owned();
    }
    let result = match request.split_once(' ').map(|(verb, id)| (verb, id.parse())) {
        Some(("allow", Ok(id))) => trust(firewall, config, id),
        Some(("allow-once", Ok(id))) => allow_once(firewall, id),
        Some(("released", Ok(id))) => return released(id).to_string(),
        _ => Err(format!("unknown message {request}").into()),
    };
    match result {
        Ok(true) => "ok".to_owned(),
        Ok(false) => "late".to_owned(),
        Err(error) => format!("error: {error}"),
    }
}

/// Hands each block over once.
fn take(allow_minutes: u64) -> Vec<BlockedPackage> {
    let mut blocks = lock();
    blocks.polled = Some(Instant::now());
    let mut unsent = std::mem::take(&mut blocks.unsent);
    for block in &mut unsent {
        block.allow_minutes = allow_minutes;
    }
    unsent
}

fn record(
    eco: &'static str,
    pkg: &Package,
    filter: &'static str,
    reason: &str,
    pid: Option<i32>,
) -> Option<watch::Receiver<bool>> {
    let mut blocks = lock();
    let watched = blocks.polled.is_some_and(|polled| polled.elapsed() < WATCHED);
    let holds = filter == "age" && watched;
    // A repeat fetch of a held package waits on the same answer.
    let waiting = blocks.held.iter().find(|(held, wake)| {
        wake.receiver_count() > 0
            && held.eco == eco
            && held.name == pkg.name
            && held.version == pkg.version
            && held.pid == pid
    });
    if let (true, Some((_, wake))) = (holds, waiting) {
        return Some(wake.subscribe());
    }
    blocks.last_id += 1;
    let block = BlockedPackage {
        id: blocks.last_id,
        eco,
        name: pkg.name.clone(),
        version: pkg.version.clone(),
        filter,
        reason: reason.to_owned(),
        allow_minutes: 0,
        pid,
    };
    push(&mut blocks.unsent, block.clone());
    if filter != "age" {
        return None;
    }
    let (wake, allowed) = watch::channel(false);
    push(&mut blocks.held, (block, wake));
    holds.then_some(allowed)
}

/// Also saved to the config, so it survives a restart.
fn trust(firewall: &Firewall, config: &Path, id: u64) -> Result<bool, BoxError> {
    let block = held(id)?;
    let version = block.version.ok_or("only a version can be trusted")?;
    config::allow(config, block.eco, &block.name, &version)?;
    let package = PackageEntry { name: block.name, version: Some(version), reason: None };
    firewall.lift_age_check(block.eco, package, None);
    open_configured_window(firewall, block.pid);
    Ok(release(id))
}

fn allow_once(firewall: &Firewall, id: u64) -> Result<bool, BoxError> {
    let block = held(id)?;
    let package = PackageEntry { name: block.name, version: block.version, reason: None };
    firewall.lift_age_check(block.eco, package, Some(Instant::now() + ONCE));
    open_configured_window(firewall, block.pid);
    Ok(release(id))
}

/// So one install is not answered package by package: the asking process's other new packages,
/// or everyone's where the OS does not tell which process asked.
fn open_configured_window(firewall: &Firewall, pid: Option<i32>) {
    let minutes = firewall.config.allow_window_minutes;
    if minutes > 0 {
        open_allow_window(firewall, pid, Duration::from_secs(60 * minutes));
    }
}

/// Lets through that process's new packages, or everyone's without a pid, and those already waiting.
fn open_allow_window(firewall: &Firewall, pid: Option<i32>, lasting: Duration) {
    firewall.open_allow_window(pid, Instant::now() + lasting);
    for (held, wake) in &lock().held {
        if pid.is_none() || held.pid == pid {
            wake.send_replace(true);
        }
    }
}

/// Whether a held package was let through, so the app need not ask about it.
fn released(id: u64) -> bool {
    lock().held.iter().any(|(held, wake)| held.id == id && *wake.borrow())
}

fn held(id: u64) -> Result<BlockedPackage, BoxError> {
    let blocks = lock();
    let held = blocks.held.iter().find(|(held, _)| held.id == id);
    Ok(held.ok_or(format!("no new package was held back as {id}"))?.0.clone())
}

/// Returns whether a download was still waiting.
fn release(id: u64) -> bool {
    let blocks = lock();
    let Some((_, wake)) = blocks.held.iter().find(|(held, _)| held.id == id) else {
        return false;
    };
    wake.send_replace(true);
    wake.receiver_count() > 0
}

fn push<T>(list: &mut Vec<T>, item: T) {
    if list.len() == KEPT {
        list.remove(0);
    }
    list.push(item);
}

fn lock() -> std::sync::MutexGuard<'static, Blocks> {
    BLOCKS.lock().unwrap_or_else(|e| e.into_inner())
}
