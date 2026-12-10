use std::path::PathBuf;

use anyhow::Result;

pub use oath::client::{
    ClientApp, ClientConfig, ServerProfile, is_loopback_host, validate_server_url,
};

pub const GATE_APP: ClientApp = ClientApp::new("gate", "GATE");

pub fn default_config_path() -> Result<PathBuf> {
    GATE_APP.default_config_path()
}
