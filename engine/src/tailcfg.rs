use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;

/// Capability version matching modern Tailscale clients (protocol version for Noise = capver).
// Capability version 151: намеренно ниже 152 — с этой версии пиры Tailscale включают
// гибридный постквантовый handshake (ML-KEM), а при Cap < 152 используют классический WireGuard.
pub const CAPVER: u32 = 151;
pub const LB_HEADER: &str = "ts-lb";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NetInfo {
    #[serde(rename = "PreferredDERP", skip_serializing_if = "Option::is_none", default)]
    pub preferred_derp: Option<i64>,
    #[serde(rename = "LinkType", skip_serializing_if = "Option::is_none", default)]
    pub link_type: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Hostinfo {
    #[serde(rename = "IPNVersion", skip_serializing_if = "Option::is_none", default)]
    pub ipn_version: Option<String>,
    #[serde(rename = "BackendLogID", skip_serializing_if = "Option::is_none", default)]
    pub backend_log_id: Option<String>,
    #[serde(rename = "FrontendLogID", skip_serializing_if = "Option::is_none", default)]
    pub frontend_log_id: Option<String>,
    #[serde(rename = "OS", skip_serializing_if = "Option::is_none", default)]
    pub os: Option<String>,
    #[serde(rename = "OSVersion", skip_serializing_if = "Option::is_none", default)]
    pub os_version: Option<String>,
    #[serde(rename = "Distro", skip_serializing_if = "Option::is_none", default)]
    pub distro: Option<String>,
    #[serde(rename = "Hostname", skip_serializing_if = "Option::is_none", default)]
    pub hostname: Option<String>,
    #[serde(rename = "ShieldsUp", skip_serializing_if = "Option::is_none", default)]
    pub shields_up: Option<bool>,
    #[serde(rename = "Machine", skip_serializing_if = "Option::is_none", default)]
    pub machine: Option<String>,
    #[serde(rename = "GoArch", skip_serializing_if = "Option::is_none", default)]
    pub go_arch: Option<String>,
    #[serde(rename = "GoVersion", skip_serializing_if = "Option::is_none", default)]
    pub go_version: Option<String>,
    #[serde(rename = "Userspace", skip_serializing_if = "Option::is_none", default)]
    pub userspace: Option<bool>,
    #[serde(rename = "UserspaceRouter", skip_serializing_if = "Option::is_none", default)]
    pub userspace_router: Option<bool>,
    #[serde(rename = "NetInfo", skip_serializing_if = "Option::is_none", default)]
    pub net_info: Option<NetInfo>,
    #[serde(flatten)]
    pub extra: HashMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RegisterAuth {
    #[serde(rename = "AuthKey")]
    pub auth_key: String,
}

#[derive(Debug, Serialize)]
pub struct RegisterRequest {
    #[serde(rename = "Version")]
    pub version: u32,
    #[serde(rename = "NodeKey")]
    pub node_key: String,
    #[serde(rename = "OldNodeKey", skip_serializing_if = "Option::is_none")]
    pub old_node_key: Option<String>,
    #[serde(rename = "Auth", skip_serializing_if = "Option::is_none")]
    pub auth: Option<RegisterAuth>,
    #[serde(rename = "Followup", skip_serializing_if = "String::is_empty")]
    pub followup: String,
    #[serde(rename = "Hostinfo")]
    pub hostinfo: Hostinfo,
    #[serde(rename = "Ephemeral", skip_serializing_if = "std::ops::Not::not")]
    pub ephemeral: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct LoginInfo {
    #[serde(rename = "LoginName", default)]
    pub login_name: String,
    #[serde(rename = "DisplayName", default)]
    pub display_name: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct RegisterResponse {
    #[serde(rename = "AuthURL", default)]
    pub auth_url: String,
    #[serde(rename = "NodeKeyExpired", default)]
    pub node_key_expired: bool,
    #[serde(rename = "MachineAuthorized", default)]
    pub machine_authorized: bool,
    #[serde(rename = "Error", default)]
    pub error: String,
    #[serde(rename = "Login", default)]
    pub login: Option<LoginInfo>,
}

#[derive(Debug, Serialize)]
pub struct MapRequest {
    #[serde(rename = "Version")]
    pub version: u32,
    #[serde(rename = "Compress")]
    pub compress: String,
    #[serde(rename = "KeepAlive")]
    pub keep_alive: bool,
    #[serde(rename = "NodeKey")]
    pub node_key: String,
    #[serde(rename = "DiscoKey", skip_serializing_if = "Option::is_none")]
    pub disco_key: Option<String>,
    #[serde(rename = "Endpoints", skip_serializing_if = "Vec::is_empty")]
    pub endpoints: Vec<String>,
    #[serde(rename = "Stream")]
    pub stream: bool,
    #[serde(rename = "OmitPeers")]
    pub omit_peers: bool,
    #[serde(rename = "Hostinfo", skip_serializing_if = "Option::is_none")]
    pub hostinfo: Option<Hostinfo>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Node {
    #[serde(rename = "ID", default)]
    pub id: i64,
    #[serde(rename = "Name", default)]
    pub name: String,
    #[serde(rename = "Key", default)]
    pub key: String,
    #[serde(rename = "DiscoKey", default)]
    pub disco_key: String,
    #[serde(rename = "Machine", default)]
    pub machine: String,
    #[serde(rename = "Addresses", default)]
    pub addresses: Vec<String>,
    #[serde(rename = "AllowedIPs", default)]
    pub allowed_ips: Option<Vec<String>>,
    #[serde(rename = "Endpoints", default)]
    pub endpoints: Option<Vec<String>>,
    #[serde(rename = "DERP", default)]
    pub legacy_derp: Option<String>,
    #[serde(rename = "HomeDERP", default)]
    pub home_derp: Option<i64>,
    #[serde(rename = "Online", default)]
    pub online: Option<bool>,
    #[serde(rename = "LastSeen", default)]
    pub last_seen: Option<String>,
}

impl Node {
    pub fn effective_allowed_ips(&self) -> Vec<String> {
        match &self.allowed_ips {
            Some(v) if !v.is_empty() => v.clone(),
            _ => self.addresses.clone(),
        }
    }

    pub fn primary_ipv4(&self) -> Option<std::net::Ipv4Addr> {
        self.addresses.iter().find_map(|a| {
            a.split('/').next()?.parse::<IpAddr>().ok().and_then(|ip| match ip {
                IpAddr::V4(v4) => Some(v4),
                IpAddr::V6(_) => None,
            })
        })
    }

    pub fn home_derp_id(&self) -> i64 {
        if let Some(h) = self.home_derp {
            if h > 0 {
                return h;
            }
        }
        if let Some(leg) = &self.legacy_derp {
            if let Some(port) = leg.rsplit(':').next().and_then(|p| p.parse::<i64>().ok()) {
                if port > 0 {
                    return port;
                }
            }
        }
        0
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct PingRequest {
    #[serde(rename = "URL", default)]
    pub url: String,
    #[serde(rename = "URLIsNoise", default)]
    pub url_is_noise: bool,
    #[serde(rename = "Types", default)]
    pub types: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct DERPMap {
    #[serde(rename = "Regions", default)]
    pub regions: HashMap<String, DERPRegion>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DERPRegion {
    #[serde(rename = "RegionID", default)]
    pub region_id: i64,
    #[serde(rename = "RegionCode", default)]
    pub region_code: String,
    #[serde(rename = "Avoid", default)]
    pub avoid: bool,
    #[serde(rename = "Nodes", default)]
    pub nodes: Vec<DERPNode>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DERPNode {
    #[serde(rename = "Name", default)]
    pub name: String,
    #[serde(rename = "HostName", default)]
    pub host_name: String,
    #[serde(rename = "CertName", default)]
    pub cert_name: Option<String>,
    #[serde(rename = "IPv4", default)]
    pub ipv4: Option<String>,
    #[serde(rename = "STUNPort", default)]
    pub stun_port: Option<i32>,
    #[serde(rename = "DERPPort", default)]
    pub derp_port: Option<i32>,
    #[serde(rename = "InsecureForTests", default)]
    pub insecure_for_tests: bool,
}

#[derive(Debug, Default, Deserialize)]
pub struct MapResponse {
    #[serde(rename = "KeepAlive", default)]
    pub keep_alive: bool,
    #[serde(rename = "Node", default)]
    pub node: Option<Node>,
    #[serde(rename = "Peers", default)]
    pub peers: Option<Vec<Node>>,
    #[serde(rename = "PeersChanged", default)]
    pub peers_changed: Option<Vec<Node>>,
    #[serde(rename = "PeersRemoved", default)]
    pub peers_removed: Option<Vec<i64>>,
    #[serde(rename = "DERPMap", default)]
    pub derp_map: Option<DERPMap>,
    #[serde(rename = "PingRequest", default)]
    pub ping_request: Option<PingRequest>,
    #[serde(rename = "PopBrowserURL", default)]
    pub pop_browser_url: Option<String>,
    #[serde(rename = "Domain", default)]
    pub domain: Option<String>,
}

