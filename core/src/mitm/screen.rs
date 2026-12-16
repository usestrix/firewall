use crate::http::{blocked, https_url};
use crate::Firewall;
use crate::{policies, telemetry};
use rama::error::BoxError;
use rama::extensions::ExtensionsRef;
use rama::http::{Request, Response};
#[cfg(target_os = "macos")]
use rama::net::apple::networkextension::tproxy::TransparentProxyFlowMeta;
use rama::{Layer, Service};
use std::sync::Arc;
use tracing::warn;

#[derive(Clone)]
pub struct FirewallLayer {
    pub(super) firewall: Arc<Firewall>,
}

impl<S> Layer<S> for FirewallLayer {
    /// The relay clones the service it wraps, so the inner one is shared, not required to be `Clone`.
    type Service = FirewallService<Arc<S>>;

    fn layer(&self, inner: S) -> Self::Service {
        FirewallService { firewall: Arc::clone(&self.firewall), inner: Arc::new(inner) }
    }
}

#[derive(Clone)]
pub struct FirewallService<S> {
    firewall: Arc<Firewall>,
    inner: S,
}

impl<S> Service<Request> for FirewallService<S>
where
    S: Service<Request, Output = Response, Error: Into<BoxError>>,
{
    type Output = Response;
    type Error = BoxError;

    async fn serve(&self, req: Request) -> Result<Response, Self::Error> {
        if let Some(url) = https_url(&req) {
            let reason = policies::screen(&url, &self.firewall, client_pid(&req)).await;
            telemetry::screened(&self.firewall, &url, reason.as_deref());
            if let Some(reason) = reason {
                warn!(%url, "blocked by firewall: {reason}");
                return Ok(blocked(&reason));
            }
        }
        let response = self.inner.serve(req).await.map_err(Into::into);
        if response.is_err() {
            telemetry::error("upstream");
        }
        response
    }
}

/// Only the macOS extension is told which process a flow is from.
fn client_pid(req: &Request) -> Option<i32> {
    #[cfg(target_os = "macos")]
    return req.extensions().ingress()?.get_ref::<TransparentProxyFlowMeta>()?.source_app_pid;
    #[cfg(not(target_os = "macos"))]
    None
}
