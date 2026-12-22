pub mod config;
pub mod groups;
pub mod jwt;
pub mod metrics;
mod forward;
mod reverse;
use crate::common::{spawn_shutdown_watcher, TunnelType};
use std::error::Error;
use tokio::sync::watch;

use config::RemoteConfig;

pub async fn start_remote(
    config: RemoteConfig,
) -> Result<(), Box<dyn Error + Send + Sync + 'static>> {
    let shutdown_rx = spawn_shutdown_watcher();
    start_remote_with_shutdown(config, shutdown_rx).await
}

/// Start a remote tunnel driven by a caller-supplied shutdown watch channel.
/// Sending `true` on the channel triggers graceful shutdown and in-flight draining.
pub async fn start_remote_with_shutdown(
    config: RemoteConfig,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<(), Box<dyn Error + Send + Sync + 'static>> {
    match config.tunnel_type {
        TunnelType::Forward => forward::forward_remote_with_shutdown(config, shutdown_rx).await,
        TunnelType::Reverse => reverse::reverse_remote_with_shutdown(config, shutdown_rx).await,
    }
}
