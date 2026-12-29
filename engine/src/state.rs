use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistState {
    pub machine_private: String,
    pub node_private: String,
    pub disco_private: String,
    pub server_url: String,
    pub hostname: String,
    pub backend_log_id: String,
    #[serde(default)]
    pub preferred_derp: Option<i64>,
    #[serde(default)]
    pub user_login: Option<String>,
}

impl PersistState {
    pub fn machine_priv(&self) -> [u8; 32] {
        crate::keys::parse_hex_key(&self.machine_private, "").unwrap_or_else(|_| crate::keys::generate_private_key())
    }
    pub fn node_priv(&self) -> [u8; 32] {
        crate::keys::parse_hex_key(&self.node_private, "").unwrap_or_else(|_| crate::keys::generate_private_key())
    }
    pub fn disco_priv(&self) -> [u8; 32] {
        crate::keys::parse_hex_key(&self.disco_private, "").unwrap_or_else(|_| crate::keys::generate_private_key())
    }

    pub fn new(server_url: &str, hostname: &str) -> Self {
        Self {
            machine_private: hex::encode(crate::keys::generate_private_key()),
            node_private: hex::encode(crate::keys::generate_private_key()),
            disco_private: hex::encode(crate::keys::generate_private_key()),
            server_url: server_url.to_string(),
            hostname: hostname.to_string(),
            backend_log_id: hex::encode(&crate::keys::random_32()[..16]),
            preferred_derp: None,
            user_login: None,
        }
    }

    pub fn load(path: &Path) -> Result<Option<Self>> {
        if !path.exists() {
            return Ok(None);
        }
        let s = std::fs::read_to_string(path).with_context(|| format!("reading state {}", path.display()))?;
        let st: PersistState = serde_json::from_str(&s).context("parsing state JSON")?;
        Ok(Some(st))
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let json = serde_json::to_string_pretty(self)?;
        std::fs::write(path, json)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }
        Ok(())
    }
}

pub fn default_state_path() -> PathBuf {
    let home = std::env::var("HOME").unwrap_or_else(|_| "/root".to_string());
    PathBuf::from(home).join(".config/tailscale-rs/state.json")
}

pub fn default_hostname() -> String {
    if let Ok(h) = std::fs::read_to_string("/proc/sys/kernel/hostname") {
        let t = h.trim();
        if !t.is_empty() {
            return sanitize_hostname(t);
        }
    }
    if let Ok(h) = std::env::var("HOSTNAME") {
        if !h.is_empty() {
            return sanitize_hostname(&h);
        }
    }
    "tailscale-rs".to_string()
}

fn sanitize_hostname(s: &str) -> String {
    let clean: String = s.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' { c } else { '-' }).collect();
    let clean = clean.trim_matches('-').to_string();
    if clean.is_empty() { "tailscale-rs".to_string() } else { clean }
}
