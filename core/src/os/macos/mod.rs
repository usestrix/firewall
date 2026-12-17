mod enclave;
mod install;
mod uninstall;

pub use uninstall::uninstall;

use crate::config::{self, FirewallConfig};
use crate::Firewall;
use crate::{blocks, mitm, org, telemetry};
use rama::bytes::Bytes;
use rama::error::BoxError;
use rama::io::BridgeIo;
use rama::layer::ConsumeErrLayer;
use rama::net::address::Domain;
use rama::net::apple::networkextension::ffi::tproxy::TransparentProxyInitConfig;
use rama::net::apple::networkextension::tproxy::{
    FlowAction, TransparentProxyConfig, TransparentProxyEngineBuilder, TransparentProxyFlowMeta,
    TransparentProxyHandler, TransparentProxyHandlerFactory, TransparentProxyNetworkRule,
    TransparentProxyRuleProtocol, TransparentProxyServiceContext,
};
use rama::net::apple::networkextension::{transparent_proxy_ffi, NwTcpStream, TcpFlow};
use rama::rt::Executor;
use rama::telemetry::tracing::apple::oslog::{OsLogLayer, Privacy};
use rama::{Layer, Service};
use std::convert::Infallible;
use std::fs::Permissions;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

const BUNDLE_ID: &str = "com.usestrix.firewall";
const KEYCHAIN_SERVICE: &str = BUNDLE_ID;
const KEYCHAIN_ACCOUNT: &str = "ca";
/// Must match `macos/LaunchAgents/com.usestrix.firewall.env.plist`, which points npm at it.
const CA_FILE: &str = "/Library/Application Support/Firewall/ca.pem";
const CONFIG_FILE: &str = "/Library/Application Support/Firewall/config.json";
/// Only root reads it, where everyone reads the rest of the folder, so it holds the API key.
const PRIVATE_CONFIG_FILE: &str = "/Library/Application Support/Firewall/service.json";

/// How the last sign-in ended: `pending`, `choose [organizations]`, `ok` or `error: ...`.
static SIGNED_IN: Mutex<String> = Mutex::new(String::new());

/// The sign-in that `choose` finishes.
static APPROVAL: Mutex<Option<org::Approval>> = Mutex::new(None);

#[derive(Clone)]
struct Handler {
    ca: Arc<mitm::CertificateAuthority>,
    hosts: Vec<&'static str>,
    firewall: Arc<Firewall>,
    service: mitm::MitmService,
}

impl TransparentProxyHandler for Handler {
    // Claim all web traffic; what to screen is decided from the ClientHello.
    fn transparent_proxy_config(&self) -> TransparentProxyConfig {
        let tcp_rule = |port| {
            TransparentProxyNetworkRule::any()
                .with_remote_port(port)
                .with_protocol(TransparentProxyRuleProtocol::Tcp)
        };
        TransparentProxyConfig::new().with_rules(vec![tcp_rule(80), tcp_rule(443)])
    }

    /// Setup requests from the app. Never empty: Swift cannot tell that from no reply.
    async fn handle_app_message(&self, _exec: Executor, message: Bytes) -> Option<Bytes> {
        let message = String::from_utf8_lossy(&message).into_owned();
        Some(Bytes::from(match message.as_str() {
            "ca" => self.ca.pem.clone(),
            // This callback's thread has too small a stack for an HTTP request.
            new if new.starts_with("sign-in ") => {
                let (device_id, device_name) = new[8..].split_once(' ').unwrap_or_default();
                let api_url = self.firewall.config.api_url.clone();
                tokio::spawn(sign_in(api_url, device_id.to_owned(), device_name.to_owned()))
                    .await
                    .unwrap_or_else(|error| format!("error: {error}"))
            }
            "signed-in" => SIGNED_IN.lock().unwrap().clone(),
            new if new.starts_with("choose ") => {
                let api_url = self.firewall.config.api_url.clone();
                tokio::spawn(choose(api_url, new[7..].to_owned()))
                    .await
                    .unwrap_or_else(|error| format!("error: {error}"))
            }
            "settings" => settings(&self.firewall.config),
            new if new.starts_with("settings ") => {
                save_settings(&self.firewall.config.api_url, &new[9..])
                    .unwrap_or_else(|error| format!("error: {error}"))
            }
            "sign-out" => match sign_out() {
                Ok(()) => "ok".to_owned(),
                Err(error) => format!("error: {error}"),
            },
            other => blocks::answer(&self.firewall, CONFIG_FILE.as_ref(), other),
        }))
    }

    async fn match_tcp_flow(
        &self,
        _exec: Executor,
        meta: TransparentProxyFlowMeta,
    ) -> FlowAction<impl Service<BridgeIo<TcpFlow, NwTcpStream>, Output = (), Error = Infallible>>
    {
        // Skip peeking when the client's own hostname is not a registry; it could misreport it.
        let hostname = meta.remote_hostname.as_deref();
        let registry = |host: &str| self.hosts.iter().any(|h| Domain::from_static(h) == host);
        if hostname.is_some_and(|host| !registry(host)) {
            return FlowAction::Passthrough;
        }
        let service = ConsumeErrLayer::trace_as_debug().into_layer(self.service.clone());
        FlowAction::Intercept { service, meta }
    }
}

#[derive(Clone, Copy)]
struct Factory;

impl TransparentProxyHandlerFactory for Factory {
    type Handler = Handler;
    type Error = BoxError;

    /// Build inside the future: spawning outside the engine's runtime panics.
    async fn create_transparent_proxy_handler(
        &self,
        ctx: TransparentProxyServiceContext,
    ) -> Result<Self::Handler, Self::Error> {
        let handler = handler(ctx.executor);
        if handler.is_err() {
            telemetry::send().await;
        }
        handler
    }
}

pub fn system_config() -> Option<PathBuf> {
    Some(CONFIG_FILE.into())
}

fn handler(exec: Executor) -> Result<Handler, BoxError> {
    telemetry::set_mode("extension");
    telemetry::heartbeat();
    // An admin may have created it readable, or moved in a user's; it is fine for it to be missing.
    let _ = std::os::unix::fs::chown(PRIVATE_CONFIG_FILE, Some(0), Some(0));
    let _ = std::fs::set_permissions(PRIVATE_CONFIG_FILE, Permissions::from_mode(0o600));
    let config = load_config().inspect_err(|_| telemetry::error("config"))?;
    let firewall = Arc::new(Firewall::new(config));
    let hosts = firewall.hosts();
    let key = enclave::EnclaveKey::load_or_create().inspect_err(|_| telemetry::error("enclave"))?;
    let signer: mitm::CaSigner = Arc::new(key);
    let ca = install::certificate_authority(&hosts, &*signer);
    let ca = Arc::new(ca.inspect_err(|_| telemetry::error("ca"))?);
    let service = mitm::mitm_service(firewall.clone(), &ca, signer, None, exec);
    Ok(Handler { ca, hosts, firewall, service })
}

/// Replies with the page to open and the code to show; the approval is awaited in the background.
async fn sign_in(api_url: String, device_id: String, device_name: String) -> String {
    let sign_in = match org::sign_in(&api_url).await {
        Ok(sign_in) => sign_in,
        Err(error) => return format!("error: {error}"),
    };
    let page = format!("{} {}", sign_in.verification_uri_complete, sign_in.user_code);
    *SIGNED_IN.lock().unwrap() = "pending".to_owned();
    tokio::spawn(async move {
        let outcome = match org::approval(&api_url, sign_in, &device_id, &device_name).await {
            Ok(approval) => {
                let organizations = serde_json::json!(approval.organizations);
                *APPROVAL.lock().unwrap() = Some(approval);
                format!("choose {organizations}")
            }
            Err(error) => format!("error: {error}"),
        };
        *SIGNED_IN.lock().unwrap() = outcome;
    });
    page
}

async fn choose(api_url: String, organization: String) -> String {
    let Some(approval) = APPROVAL.lock().unwrap().take() else {
        return "error: no sign-in is waiting".to_owned();
    };
    match org::key(&api_url, &approval, &organization).await {
        Ok(key) => save_api_key(&key),
        Err(error) => format!("error: {error}"),
    }
}

/// The running settings, as a save restarts the firewall.
fn settings(running: &FirewallConfig) -> String {
    let settings = running.settings();
    let (organization, mut managed) = org::organization();
    managed.retain(|key| settings.contains_key(key));
    serde_json::json!({
        "settings": settings,
        "managed": managed,
        "signed_in": running.api_key.is_some() && !org::expired(),
        "expired": running.api_key.is_some() && org::expired(),
        "organization": organization,
    })
    .to_string()
}

/// Applies at the next restart. A new server needs a new sign-in, so the old key goes.
fn save_settings(api_url: &str, settings: &str) -> std::io::Result<String> {
    config::set_settings(CONFIG_FILE.as_ref(), settings, &org::organization().1)?;
    if load_config()?.api_url == api_url {
        return Ok("ok".to_owned());
    }
    sign_out()?;
    Ok("sign-in".to_owned())
}

/// Applies at the next restart. An admin may have put the key in either file.
fn sign_out() -> std::io::Result<()> {
    config::clear_api_key(CONFIG_FILE.as_ref())?;
    config::clear_api_key(PRIVATE_CONFIG_FILE.as_ref())?;
    std::fs::set_permissions(PRIVATE_CONFIG_FILE, Permissions::from_mode(0o600))
}

/// Applies at the next restart.
fn save_api_key(key: &str) -> String {
    let saved = config::set_api_key(PRIVATE_CONFIG_FILE.as_ref(), key).and_then(|()| {
        std::fs::set_permissions(PRIVATE_CONFIG_FILE, Permissions::from_mode(0o600))
    });
    match saved {
        Ok(()) => "ok".to_owned(),
        Err(error) => format!("error: {error}"),
    }
}

fn load_config() -> std::io::Result<FirewallConfig> {
    FirewallConfig::load_from(&[CONFIG_FILE.into(), PRIVATE_CONFIG_FILE.into()])
}

/// stderr is invisible in a system extension, so events go to the unified log:
/// `log stream --predicate 'subsystem == "com.usestrix.firewall"'`.
fn init(_config: Option<&TransparentProxyInitConfig>) -> bool {
    // A panic crossing the FFI boundary aborts, and its message would go to stderr.
    std::panic::set_hook(Box::new(|panic| tracing::error!("{panic}")));
    if let Ok(oslog) = OsLogLayer::new(BUNDLE_ID, "extension") {
        let oslog = oslog.with_privacy(Privacy::Public);
        let _ =
            tracing_subscriber::registry().with(crate::log_filter("info")).with(oslog).try_init();
    }
    true
}

transparent_proxy_ffi! {
    init = init,
    engine_builder = TransparentProxyEngineBuilder::new(Factory),
}
