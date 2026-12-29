use crate::derp::DerpManager;
use crate::disco::{self, DiscoMessage};
use crate::keys;
use crate::netcheck::StunProber;
use crate::stun;
use crate::tailcfg::Node;
use anyhow::Result;
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::StaticSecret;
use ipnet::IpNet;
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::{oneshot, Notify};

#[derive(Debug)]
pub enum Source {
    Udp(SocketAddr),
    Derp { region: i64, src_node_pub: [u8; 32] },
}

pub struct Peer {
    id: i64,
    node_pub: [u8; 32],
    wg: Mutex<Tunn>,
    net: Mutex<PeerNet>,
}

struct PeerNet {
    name: String,
    disco_key: [u8; 32],
    online: Option<bool>,
    allowed_nets: Vec<IpNet>,
    addresses: Vec<IpAddr>,
    endpoints: Vec<SocketAddr>,
    home_derp: i64,
    best_ep: Option<(SocketAddr, Instant)>,
    last_disco_sent: Option<Instant>,
}

#[allow(dead_code)]
#[derive(Clone, Debug)]
pub struct PeerStatus {
    pub id: i64,
    pub name: String,
    pub ip: Option<IpAddr>,
    pub online: Option<bool>,
    pub endpoints: Vec<SocketAddr>,
    pub home_derp: i64,
    pub direct_path: Option<SocketAddr>,
    pub is_exit_node: bool,
}

struct PeersState {
    list: Vec<Arc<Peer>>,
    by_ip: HashMap<IpAddr, Arc<Peer>>,
    by_node_pub: HashMap<[u8; 32], Arc<Peer>>,
    by_disco: HashMap<[u8; 32], Arc<Peer>>,
    self_ips: Vec<IpAddr>,
    self_name: String,
}

pub struct Engine {
    pub node_priv: [u8; 32],
    pub node_pub: [u8; 32],
    pub disco_priv: [u8; 32],
    pub disco_pub: [u8; 32],
    pub udp: Arc<UdpSocket>,
    pub derp: Arc<DerpManager>,
    pub stun: Arc<StunProber>,
    peers: RwLock<PeersState>,
    home_derp: Mutex<i64>,
    pub inbound_ip: Arc<Mutex<VecDeque<Vec<u8>>>>,
    pub netstack_notify: Arc<Notify>,
    ping_waiters: Arc<Mutex<HashMap<(Ipv4Addr, u16, u16), oneshot::Sender<()>>>>,
    discovered_endpoints: Mutex<Vec<SocketAddr>>,
    exit_node: RwLock<Option<String>>,
}

impl Engine {
    pub fn new(
        node_priv: [u8; 32],
        disco_priv: [u8; 32],
        udp: Arc<UdpSocket>,
        derp: Arc<DerpManager>,
        stun: Arc<StunProber>,
    ) -> Arc<Self> {
        Arc::new(Self {
            node_pub: keys::public_from_private(&node_priv),
            disco_pub: keys::public_from_private(&disco_priv),
            node_priv,
            disco_priv,
            udp,
            derp,
            stun,
            peers: RwLock::new(PeersState {
                list: Vec::new(),
                by_ip: HashMap::new(),
                by_node_pub: HashMap::new(),
                by_disco: HashMap::new(),
                self_ips: Vec::new(),
                self_name: String::new(),
            }),
            home_derp: Mutex::new(0),
            inbound_ip: Arc::new(Mutex::new(VecDeque::new())),
            netstack_notify: Arc::new(Notify::new()),
            ping_waiters: Arc::new(Mutex::new(HashMap::new())),
            discovered_endpoints: Mutex::new(Vec::new()),
            exit_node: RwLock::new(None),
        })
    }

    pub fn set_home_derp(&self, h: i64) {
        *self.home_derp.lock().unwrap() = h;
    }

    pub fn home_derp(&self) -> i64 {
        *self.home_derp.lock().unwrap()
    }

    pub fn self_ips(&self) -> Vec<IpAddr> {
        self.peers.read().unwrap().self_ips.clone()
    }

    pub fn update_self(&self, node: &Node) {
        let mut s = self.peers.write().unwrap();
        s.self_ips = node.addresses.iter().filter_map(|a| a.split('/').next()?.parse::<IpAddr>().ok()).collect();
        s.self_name = node.name.clone();
        if let Some(h) = Some(node.home_derp_id()).filter(|&x| x > 0) {
            if self.home_derp() == 0 {
                *self.home_derp.lock().unwrap() = h;
            }
        }
    }

    pub fn update_peers(&self, nodes: Vec<Node>) {
        let mut s = self.peers.write().unwrap();
        let mut new_list = Vec::new();
        let mut new_by_ip = HashMap::new();
        let mut new_by_np = HashMap::new();
        let mut new_by_disco = HashMap::new();
        let mut seen = HashMap::<i64, ()>::new();

        for n in &nodes {
            if n.id != 0 && seen.insert(n.id, ()).is_some() {
                continue; // duplicate node id (Peers vs PeersChanged)
            }
            let Some(node_pub) = keys::parse_hex_key(&n.key, "nodekey:").ok() else { continue };
            if node_pub.iter().all(|&b| b == 0) || node_pub == self.node_pub {
                continue;
            }
            let disco_key = keys::parse_key_or_zero(&n.disco_key);
            let allowed: Vec<IpNet> = n.effective_allowed_ips().iter().filter_map(|c| c.parse::<IpNet>().ok()).collect();
            let eps: Vec<SocketAddr> = n.endpoints.as_deref().unwrap_or(&[]).iter().filter_map(|e| e.parse::<SocketAddr>().ok()).collect();
            let name = n.name.trim_end_matches('.').to_string();
            let addrs: Vec<IpAddr> = n.addresses.iter().filter_map(|a| a.split('/').next()?.parse::<IpAddr>().ok()).collect();

            let arc = if let Some(existing) = s.by_node_pub.get(&node_pub) {
                {
                    let mut pn = existing.net.lock().unwrap();
                    pn.name = name;
                    pn.online = n.online;
                    pn.allowed_nets = allowed.clone();
                    pn.addresses = addrs.clone();
                    pn.endpoints = eps;
                    pn.home_derp = n.home_derp_id();
                    if disco_key.iter().any(|&b| b != 0) {
                        pn.disco_key = disco_key;
                    }
                }
                existing.clone()
            } else {
                let sk = StaticSecret::from(self.node_priv);
                let pk = boringtun::x25519::PublicKey::from(node_pub);
                let tunn = Tunn::new(sk, pk, None, Some(25), (n.id.max(1) as u32) & 0x7fff, None);
                Arc::new(Peer {
                    id: n.id,
                    node_pub,
                    wg: Mutex::new(tunn),
                    net: Mutex::new(PeerNet {
                        name,
                        disco_key,
                        online: n.online,
                        allowed_nets: allowed.clone(),
                        addresses: addrs.clone(),
                        endpoints: eps,
                        home_derp: n.home_derp_id(),
                        best_ep: None,
                        last_disco_sent: None,
                    }),
                })
            };

            for net in &allowed {
                if let Some(ip) = single_host_ip(net) {
                    new_by_ip.insert(ip, arc.clone());
                }
            }
            for ip in &addrs {
                new_by_ip.insert(*ip, arc.clone());
            }
            let pk_disco = arc.net.lock().unwrap().disco_key;
            new_by_np.insert(node_pub, arc.clone());
            if pk_disco.iter().any(|&b| b != 0) {
                new_by_disco.insert(pk_disco, arc.clone());
            }
            new_list.push(arc);
        }

        s.list = new_list;
        s.by_ip = new_by_ip;
        s.by_node_pub = new_by_np;
        s.by_disco = new_by_disco;
    }


    pub fn apply_map_peers(&self, full_peers: Option<Vec<Node>>, changed: Option<Vec<Node>>, removed: Option<Vec<i64>>) {
        if let Some(ps) = full_peers {
            if !ps.is_empty() {
                self.update_peers(ps);
                return;
            }
        }
        if changed.as_ref().map(|c| !c.is_empty()).unwrap_or(false) || removed.as_ref().map(|r| !r.is_empty()).unwrap_or(false) {
            self.apply_delta(changed, removed);
        }
    }

    pub fn peer_statuses(&self) -> Vec<PeerStatus> {
        let s = self.peers.read().unwrap();
        s.list.iter().map(|p| {
            let n = p.net.lock().unwrap();
            PeerStatus {
                id: p.id,
                name: n.name.clone(),
                ip: n.addresses.iter().copied().find(|i| matches!(i, IpAddr::V4(_))).or_else(|| n.addresses.first().copied()),
                online: n.online,
                endpoints: n.endpoints.clone(),
                home_derp: n.home_derp,
                direct_path: n.best_ep.map(|x| x.0),
                is_exit_node: n.allowed_nets.iter().any(|net| net.prefix_len() == 0),
            }
        }).collect()
    }

    pub fn find_peer_by_name_or_ip(&self, q: &str) -> Option<(Arc<Peer>, IpAddr)> {
        if let Ok(ip) = q.parse::<IpAddr>() {
            if let Some(p) = self.find_peer_for_ip(ip) {
                return Some((p, ip));
            }
        }
        let qn = q.trim_end_matches('.');
        let s = self.peers.read().unwrap();
        for p in &s.list {
            let n = p.net.lock().unwrap();
            if n.name == q || n.name.starts_with(&format!("{}.", qn)) || n.name.split('.').next() == Some(qn) {
                if let Some(ip) = n.addresses.iter().find(|i| matches!(i, IpAddr::V4(_))).or(n.addresses.first()) {
                    return Some((p.clone(), *ip));
                }
            }
        }
        None
    }

    pub fn set_exit_node(&self, target: Option<String>) {
        let clean = target.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
        if let Ok(mut g) = self.exit_node.write() {
            *g = clean;
        }
    }

    pub fn get_exit_node(&self) -> Option<String> {
        self.exit_node.read().ok().and_then(|g| g.clone())
    }

    /// Resolve the active exit node peer (if configured and present in netmap).
    pub fn active_exit_node_peer(&self) -> Option<(String, Arc<Peer>)> {
        let target = self.get_exit_node()?;
        let (p, _) = self.find_peer_by_name_or_ip(&target)?;
        let (is_exit, name) = p.net.lock().map(|n| {
            (n.allowed_nets.iter().any(|net| net.prefix_len() == 0), n.name.clone())
        }).unwrap_or((false, target));
        if is_exit { Some((name, p)) } else { None }
    }

    pub fn has_route_to(&self, ip: IpAddr) -> bool {
        self.find_peer_for_ip(ip).is_some()
    }

    fn find_peer_for_ip(&self, ip: IpAddr) -> Option<Arc<Peer>> {
        let s = self.peers.read().unwrap();
        if let Some(p) = s.by_ip.get(&ip) {
            return Some(p.clone());
        }
        // Specific (non-/0) routes like subnet routers take priority over exit node.
        for p in &s.list {
            let n = p.net.lock().unwrap();
            if n.allowed_nets.iter().any(|net| net.prefix_len() > 0 && net.contains(&ip)) {
                return Some(p.clone());
            }
        }
        drop(s);
        // If user selected an Exit Node, route all remaining traffic strictly through it.
        if let Some((_, peer)) = self.active_exit_node_peer() {
            return Some(peer);
        }
        // No explicit exit node: only tailnet/specific routes by default (avoid random exit node).
        None
    }

    pub fn apply_delta(&self, changed: Option<Vec<Node>>, removed: Option<Vec<i64>>) {
        let mut s = self.peers.write().unwrap();
        if let Some(rem) = removed {
            let rem_set: std::collections::HashSet<i64> = rem.into_iter().collect();
            s.list.retain(|p| !rem_set.contains(&p.id));
            s.by_ip.retain(|_, p| !rem_set.contains(&p.id));
            s.by_node_pub.retain(|_, p| !rem_set.contains(&p.id));
            s.by_disco.retain(|_, p| !rem_set.contains(&p.id));
        }
        if let Some(ch) = changed {
            for n in ch {
                self.upsert_peer_locked(&mut s, &n);
            }
        }
    }

    fn upsert_peer_locked(&self, s: &mut PeersState, n: &Node) {
        let Some(node_pub) = keys::parse_hex_key(&n.key, "nodekey:").ok() else { return };
        if node_pub.iter().all(|&b| b == 0) || node_pub == self.node_pub { return; }
        let disco_key = keys::parse_key_or_zero(&n.disco_key);
        let allowed: Vec<IpNet> = n.effective_allowed_ips().iter().filter_map(|c| c.parse::<IpNet>().ok()).collect();
        let addrs: Vec<IpAddr> = n.addresses.iter().filter_map(|a| a.split('/').next()?.parse::<IpAddr>().ok()).collect();
        let name = n.name.trim_end_matches('.').to_string();

        let arc = if let Some(existing) = s.by_node_pub.get(&node_pub) {
            {
                let mut pn = existing.net.lock().unwrap();
                pn.name = name.clone();
                if n.online.is_some() { pn.online = n.online; }
                if !allowed.is_empty() { pn.allowed_nets = allowed.clone(); }
                if !addrs.is_empty() { pn.addresses = addrs.clone(); }
                if n.endpoints.is_some() {
                    pn.endpoints = n.endpoints.as_deref().unwrap_or(&[]).iter().filter_map(|e| e.parse::<SocketAddr>().ok()).collect();
                }
                if n.home_derp_id() > 0 { pn.home_derp = n.home_derp_id(); }
                if disco_key.iter().any(|&b| b != 0) { pn.disco_key = disco_key; }
            }
            existing.clone()
        } else {
            let sk = StaticSecret::from(self.node_priv);
            let pk = boringtun::x25519::PublicKey::from(node_pub);
            let eps: Vec<SocketAddr> = n.endpoints.as_deref().unwrap_or(&[]).iter().filter_map(|e| e.parse::<SocketAddr>().ok()).collect();
            let tunn = Tunn::new(sk, pk, None, Some(25), (n.id.max(1) as u32) & 0x7fff, None);
            Arc::new(Peer {
                id: n.id,
                node_pub,
                wg: Mutex::new(tunn),
                net: Mutex::new(PeerNet {
                    name: name.clone(),
                    disco_key,
                    online: n.online,
                    allowed_nets: allowed.clone(),
                    addresses: addrs.clone(),
                    endpoints: eps,
                    home_derp: n.home_derp_id(),
                    best_ep: None,
                    last_disco_sent: None,
                }),
            })
        };

        s.list.retain(|p| p.id != arc.id);
        s.list.push(arc.clone());
        // Rebuild index maps cleanly from full list (small N, consistent, no stale keys).
        s.by_ip.clear();
        s.by_node_pub.clear();
        s.by_disco.clear();
        for p in &s.list {
            let pn = p.net.lock().unwrap();
            for net in &pn.allowed_nets {
                if let Some(ip) = single_host_ip(net) { s.by_ip.insert(ip, p.clone()); }
            }
            for ip in &pn.addresses { s.by_ip.insert(*ip, p.clone()); }
            s.by_node_pub.insert(p.node_pub, p.clone());
            if pn.disco_key.iter().any(|&b| b != 0) { s.by_disco.insert(pn.disco_key, p.clone()); }
        }
    }

    fn list_as_nodes(&self) -> Vec<Node> {
        let s = self.peers.read().unwrap();
        s.list.iter().map(|p| {
            let n = p.net.lock().unwrap();
            Node {
                id: p.id,
                name: n.name.clone(),
                key: keys::prefixed_hex("nodekey:", &p.node_pub),
                disco_key: if n.disco_key.iter().any(|&b| b != 0) { keys::prefixed_hex("discokey:", &n.disco_key) } else { String::new() },
                machine: String::new(),
                addresses: n.addresses.iter().map(|a| match a { IpAddr::V4(_) => format!("{}/32", a), IpAddr::V6(_) => format!("{}/128", a) }).collect(),
                allowed_ips: Some(n.allowed_nets.iter().map(|x| x.to_string()).collect()),
                endpoints: Some(n.endpoints.iter().map(|e| e.to_string()).collect()),
                legacy_derp: None,
                home_derp: Some(n.home_derp),
                online: n.online,
                last_seen: None,
            }
        }).collect()
    }

    fn set_best_ep(&self, peer: &Peer, ep: SocketAddr) {
        peer.net.lock().unwrap().best_ep = Some((ep, Instant::now()));
    }

    pub async fn start_io(self: &Arc<Self>) {
        // UDP receive loop
        let this = self.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65536];
            loop {
                match this.udp.recv_from(&mut buf).await {
                    Ok((n, src)) => {
                        let pkt = buf[..n].to_vec();
                        this.handle_incoming(pkt, Source::Udp(src)).await;
                    }
                    Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
                }
            }
        });
    }

    pub async fn handle_derp_recv(self: &Arc<Self>, mut rx: tokio::sync::mpsc::Receiver<(i64, [u8; 32], Vec<u8>)>) {
        while let Some((region, src_node_pub, pkt)) = rx.recv().await {
            self.handle_incoming(pkt, Source::Derp { region, src_node_pub }).await;
        }
    }

    async fn handle_incoming(self: &Arc<Self>, pkt: Vec<u8>, source: Source) {
        match &source {
            Source::Udp(src) => {
                if stun::is_stun(&pkt) {
                    if let Some(tx) = stun::parse_binding_request(&pkt) {
                        let resp = stun::response(&tx, *src);
                        let _ = self.udp.send_to(&resp, *src).await;
                        return;
                    }
                    if self.stun.handle_packet(&pkt) {
                        return;
                    }
                }
                if disco::looks_like_disco(&pkt) {
                    self.handle_disco(&pkt, source).await;
                    return;
                }
            }
            Source::Derp { .. } => {
                if disco::looks_like_disco(&pkt) {
                    self.handle_disco(&pkt, source).await;
                    return;
                }
            }
        }

        // WireGuard datagram
        tracing::debug!(len = pkt.len(), from = ?source, "non-disco/non-stun packet");
        let candidates: Vec<Arc<Peer>> = match &source {
            Source::Derp { src_node_pub, .. } => {
                let s = self.peers.read().unwrap();
                match s.by_node_pub.get(src_node_pub) {
                    Some(p) => vec![p.clone()],
                    None => return,
                }
            }
            Source::Udp(_) => self.peers.read().unwrap().list.clone(),
        };

        for peer in candidates {
            let mut out = vec![0u8; 65536];
            let mut net_out: Vec<Vec<u8>> = Vec::new();
            let mut tun_out: Vec<Vec<u8>> = Vec::new();
            let matched = {
                let mut wg = peer.wg.lock().unwrap();
                let src_ip = match &source { Source::Udp(sa) => Some(sa.ip()), Source::Derp { .. } => None };
                let first = wg.decapsulate(src_ip, &pkt, &mut out);
                if let TunnResult::Err(e) = &first {
                    tracing::debug!(peer = peer.id, err = ?e, "decapsulate failed");
                }
                if matches!(first, TunnResult::Err(_)) {
                    false
                } else {
                    let mut res = first;
                    loop {
                        match res {
                            TunnResult::WriteToNetwork(b) => net_out.push(b.to_vec()),
                            TunnResult::WriteToTunnelV4(b, _) | TunnResult::WriteToTunnelV6(b, _) => {
                                if !b.is_empty() {
                                    tun_out.push(b.to_vec());
                                }
                            }
                            TunnResult::Done | TunnResult::Err(_) => break,
                        }
                        res = wg.decapsulate(None, &[], &mut out);
                    }
                    true
                }
            };
            if matched {
                tracing::info!(peer = peer.id, tun_pkts = tun_out.len(), net_pkts = net_out.len(), "WG session active");
                if let Source::Udp(src) = source {
                    self.set_best_ep(&peer, src);
                }
                for p in tun_out {
                    self.handle_inbound_ip(&p).await;
                }
                for wg_bytes in net_out {
                    match &source {
                        Source::Udp(src) => {
                            let _ = self.udp.send_to(&wg_bytes, *src).await;
                        }
                        Source::Derp { region, src_node_pub } => {
                            self.derp.send(*region, *src_node_pub, wg_bytes).await;
                        }
                    }
                }
                return;
            }
        }
    }

    async fn handle_disco(&self, pkt: &[u8], source: Source) {
        let Some((sender_disco, msg)) = disco::decode(pkt, &self.disco_priv) else { return };
        let peer = {
            let s = self.peers.read().unwrap();
            s.by_disco.get(&sender_disco).cloned()
        };
        let Some(peer) = peer else { return };

        tracing::debug!(msg = ?msg, "disco message received");
        match msg {
            DiscoMessage::Ping { tx_id, node_key } => {
                if node_key.iter().any(|&b| b != 0) && node_key != peer.node_pub {
                    return;
                }
                let local_sa = self.udp.local_addr().unwrap_or_else(|_| "0.0.0.0:41641".parse().unwrap());
                let pong = DiscoMessage::Pong { tx_id, src: local_sa };
                let enc = disco::encode(&pong, &self.disco_pub, &self.disco_priv, &sender_disco);
                match &source {
                    Source::Udp(src) => {
                        let _ = self.udp.send_to(&enc, *src).await;
                    }
                    Source::Derp { region, .. } => {
                        self.derp.send(*region, peer.node_pub, enc).await;
                    }
                }
            }
            DiscoMessage::Pong { .. } => {
                if let Source::Udp(src) = source {
                    self.set_best_ep(&peer, src);
                    let init = {
                        let mut wg = peer.wg.lock().unwrap();
                        let mut b = vec![0u8; 256];
                        match wg.format_handshake_initiation(&mut b, false) {
                            TunnResult::WriteToNetwork(bytes) => Some(bytes.to_vec()),
                            _ => None,
                        }
                    };
                    if let Some(hs) = init {
                        let _ = self.udp.send_to(&hs, src).await;
                    }
                }
            }
            DiscoMessage::CallMeMaybe { endpoints } => {
                for ep in endpoints.into_iter().take(8) {
                    let ping = DiscoMessage::Ping { tx_id: crate::stun::random_tx_id(), node_key: self.node_pub };
                    let enc = disco::encode(&ping, &self.disco_pub, &self.disco_priv, &sender_disco);
                    let _ = self.udp.send_to(&enc, ep).await;
                }
            }
        }
    }

    async fn handle_inbound_ip(&self, pkt: &[u8]) {
        if pkt.len() < 20 || pkt[0] >> 4 != 4 {
            return;
        }
        let ihl = ((pkt[0] & 0x0f) as usize) * 4;
        if pkt.len() < ihl + 8 || pkt[9] != 1 {
            // Feed smoltcp (TCP etc.)
            self.inbound_ip.lock().unwrap().push_back(pkt.to_vec());
            self.netstack_notify.notify_one();
            return;
        }
        let icmp_type = pkt[ihl];
        if icmp_type == 8 {
            // Echo request to us -> reply directly
            let mut reply = pkt.to_vec();
            reply[ihl] = 0;
            reply[ihl + 2] = 0;
            reply[ihl + 3] = 0;
            let src: [u8; 4] = reply[12..16].try_into().unwrap();
            let dst: [u8; 4] = reply[16..20].try_into().unwrap();
            reply[12..16].copy_from_slice(&dst);
            reply[16..20].copy_from_slice(&src);
            let csum = internet_checksum(&reply[ihl..]);
            reply[ihl + 2..ihl + 4].copy_from_slice(&csum.to_be_bytes());
            self.send_ip_packet(&reply).await;
        } else if icmp_type == 0 {
            let id = u16::from_be_bytes([pkt[ihl + 4], pkt[ihl + 5]]);
            let seq = u16::from_be_bytes([pkt[ihl + 6], pkt[ihl + 7]]);
            let src_ip = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
            if let Some(tx) = self.ping_waiters.lock().unwrap().remove(&(src_ip, id, seq)) {
                let _ = tx.send(());
            }
        } else {
            self.inbound_ip.lock().unwrap().push_back(pkt.to_vec());
            self.netstack_notify.notify_one();
        }
    }

    /// Trigger NAT hole punching with a peer: disco pings to endpoints and CallMeMaybe over home DERP.
    pub async fn trigger_nat_traversal(&self, peer_node_pub: &[u8; 32]) {
        let (endpoints, home_derp, disco_key) = {
            let s = self.peers.read().unwrap();
            let Some(p) = s.by_node_pub.get(peer_node_pub) else { return };
            let n = p.net.lock().unwrap();
            (n.endpoints.clone(), n.home_derp, n.disco_key)
        };
        if disco_key.iter().all(|&b| b == 0) {
            return;
        }
        // Send disco Ping to endpoints directly
        for ep in endpoints.iter().take(8) {
            let ping = DiscoMessage::Ping { tx_id: stun::random_tx_id(), node_key: self.node_pub };
            let enc = disco::encode(&ping, &self.disco_pub, &self.disco_priv, &disco_key);
            let _ = self.udp.send_to(&enc, *ep).await;
        }
        // CallMeMaybe via DERP so peer dials back to our endpoints.
        let local_port = self.udp.local_addr().map(|s| s.port()).unwrap_or(41641);
        let mut my_eps: Vec<SocketAddr> = self.endpoints_cached();
        for ep in crate::netcheck::local_lan_addrs(local_port) {
            if !my_eps.contains(&ep) {
                my_eps.push(ep);
            }
        }
        if my_eps.is_empty() {
            my_eps.push(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)), local_port));
        }
        if home_derp > 0 {
            let cmm = DiscoMessage::CallMeMaybe { endpoints: my_eps };
            let enc = disco::encode(&cmm, &self.disco_pub, &self.disco_priv, &disco_key);
            self.derp.send(home_derp, *peer_node_pub, enc).await;
        }
    }

    pub fn endpoints_cached(&self) -> Vec<SocketAddr> {
        self.discovered_endpoints.lock().unwrap().clone()
    }

    pub fn set_endpoints_cache(&self, eps: Vec<SocketAddr>) {
        *self.discovered_endpoints.lock().unwrap() = eps;
    }

    pub async fn send_ip_packet(&self, pkt: &[u8]) {
        if pkt.len() < 20 {
            return;
        }
        let dest_ip: Option<IpAddr> = match pkt[0] >> 4 {
            4 if pkt.len() >= 20 => Some(IpAddr::V4(Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]))),
            6 if pkt.len() >= 40 => {
                let mut a = [0u8; 16];
                a.copy_from_slice(&pkt[24..40]);
                Some(IpAddr::V6(a.into()))
            }
            _ => None,
        };
        let Some(dest) = dest_ip else { return };
        let Some(peer) = self.find_peer_for_ip(dest) else {
            tracing::debug!(dest = %dest, "no tailscale peer for IP");
            return;
        };
        self.wg_send_to_peer(&peer, pkt).await;
    }

    async fn wg_send_to_peer(&self, peer: &Arc<Peer>, pkt: &[u8]) {
        let wg_out: Option<Vec<u8>> = {
            let mut wg = peer.wg.lock().unwrap();
            let mut buf = vec![0u8; pkt.len() + 256];
            match wg.encapsulate(pkt, &mut buf) {
                TunnResult::WriteToNetwork(b) => Some(b.to_vec()),
                _ => None,
            }
        };
        if let Some(bytes) = wg_out {
            tracing::debug!(peer = peer.id, bytes = bytes.len(), "sending WG bytes");
            self.route_wg_bytes(peer, bytes).await;
        } else {
            tracing::debug!(peer = peer.id, "encapsulate queued (no session yet)");
        }
        // Occasionally run disco to keep NAT mappings alive / find direct paths.
        let should_disco = {
            let mut n = peer.net.lock().unwrap();
            let has_direct = n.best_ep.map(|(_, at)| at.elapsed() < Duration::from_secs(60)).unwrap_or(false);
            // While there is no direct path yet, retry disco/NAT traversal quickly so a lost
            // initial UDP ping or transient NAT mapping does not leave us relay-only for long.
            let interval = if has_direct { Duration::from_secs(15) } else { Duration::from_secs(3) };
            let due = n.last_disco_sent.map(|t| t.elapsed() > interval).unwrap_or(true);
            if due {
                n.last_disco_sent = Some(Instant::now());
            }
            due
        };
        if should_disco {
            self.trigger_nat_traversal(&peer.node_pub).await;
        }
    }

    async fn route_wg_bytes(&self, peer: &Arc<Peer>, bytes: Vec<u8>) {
        let best: Option<SocketAddr> = {
            let n = peer.net.lock().unwrap();
            match n.best_ep {
                Some((ep, at)) if at.elapsed() < Duration::from_secs(60) => Some(ep),
                _ => None,
            }
        };
        let force_derp = std::env::var_os("TSRS_FORCE_DERP").is_some();
        if let Some(ep) = best.filter(|_| !force_derp) {
            let _ = self.udp.send_to(&bytes, ep).await;
            return;
        }
        // No direct path yet: try endpoints via UDP and send via home DERP simultaneously.
        let (endpoints, home_derp) = {
            let n = peer.net.lock().unwrap();
            (n.endpoints.clone(), n.home_derp)
        };
        if !force_derp {
            for ep in endpoints.into_iter().take(8) {
                let _ = self.udp.send_to(&bytes, ep).await;
            }
        }
        if home_derp > 0 {
            self.derp.send(home_derp, peer.node_pub, bytes).await;
        } else if self.home_derp() > 0 {
            self.derp.send(self.home_derp(), peer.node_pub, bytes).await;
        }
    }

    pub async fn tick_timers(&self) {
        let list = self.peers.read().unwrap().list.clone();
        for peer in list {
            let out: Vec<Vec<u8>> = {
                let mut wg = peer.wg.lock().unwrap();
                let mut bufs = Vec::new();
                let mut b = vec![0u8; 2048];
                if let TunnResult::WriteToNetwork(bytes) = wg.update_timers(&mut b) {
                    bufs.push(bytes.to_vec());
                }
                bufs
            };
            for b in out {
                self.route_wg_bytes(&peer, b).await;
            }
        }
    }

    pub async fn ping_report(&self, target_name_or_ip: &str, count: u32) -> Result<(usize, Vec<String>)> {
        let Some((_peer, ip)) = self.find_peer_by_name_or_ip(target_name_or_ip) else {
            anyhow::bail!("peer '{}' not found in tailnet", target_name_or_ip);
        };
        let IpAddr::V4(v4) = ip else {
            anyhow::bail!("peer IPv6 ping is not supported by this minimal ping; peer has IPv4? {}", ip);
        };
        let src_ip = self.self_ips().into_iter().find_map(|i| match i { IpAddr::V4(v4) => Some(v4), _ => None })
            .ok_or_else(|| anyhow::anyhow!("no local tailnet IPv4 address assigned yet"))?;

        self.trigger_nat_traversal(&_peer.node_pub).await;
        let id: u16 = (rand::random::<u16>() & 0x7fff).max(1);
        let mut received = 0u32;
        let mut lines: Vec<String> = Vec::new();
        for seq in 1..=count.max(1) as u16 {
            let pkt = build_icmp_echo_request(src_ip, v4, id, seq, 32);
            let (tx, rx) = oneshot::channel();
            self.ping_waiters.lock().unwrap().insert((v4, id, seq), tx);
            let start = Instant::now();
            self.send_ip_packet(&pkt).await;
            match tokio::time::timeout(Duration::from_secs(4), rx).await {
                Ok(Ok(())) => {
                    received += 1;
                    lines.push(format!("ответ от {} за {:.1} мс (пакет {})", v4, start.elapsed().as_secs_f64() * 1000.0, seq));
                }
                _ => {
                    self.ping_waiters.lock().unwrap().remove(&(v4, id, seq));
                    lines.push(format!("ответа на пакет {} пока нет", seq));
                }
            }
            if seq < count.max(1) as u16 {
                tokio::time::sleep(Duration::from_millis(300)).await;
            }
        }
        Ok((received as usize, lines))
    }
}

fn single_host_ip(net: &IpNet) -> Option<IpAddr> {
    match net {
        IpNet::V4(v4) if v4.prefix_len() == 32 => Some(IpAddr::V4(v4.addr())),
        IpNet::V6(v6) if v6.prefix_len() == 128 => Some(IpAddr::V6(v6.addr())),
        _ => None,
    }
}

pub fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn build_icmp_echo_request(src: Ipv4Addr, dst: Ipv4Addr, id: u16, seq: u16, payload_len: usize) -> Vec<u8> {
    let total_len = 20 + 8 + payload_len;
    let mut pkt = vec![0u8; total_len];
    pkt[0] = 0x45;
    pkt[1] = 0;
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[4..6].copy_from_slice(&(seq).to_be_bytes());
    pkt[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 1;
    pkt[12..16].copy_from_slice(&src.octets());
    pkt[16..20].copy_from_slice(&dst.octets());
    let hcs = internet_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&hcs.to_be_bytes());

    pkt[20] = 8;
    pkt[21] = 0;
    pkt[24..26].copy_from_slice(&id.to_be_bytes());
    pkt[26..28].copy_from_slice(&seq.to_be_bytes());
    for i in 28..pkt.len() {
        pkt[i] = b'a' + ((i - 28) % 26) as u8;
    }
    let ics = internet_checksum(&pkt[20..]);
    pkt[22..24].copy_from_slice(&ics.to_be_bytes());
    pkt
}

pub fn spawn_timer_loop(engine: Arc<Engine>) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_millis(250));
        loop {
            interval.tick().await;
            engine.tick_timers().await;
        }
    });
}


#[cfg(test)]
mod routing_tests {
    use super::*;
    use crate::tailcfg::Node;

    fn mk_node(id: i64, name: &str, addr: &str, allowed: Vec<&str>) -> Node {
        Node {
            id,
            name: format!("{}.tail.net.", name),
            key: keys::prefixed_hex("nodekey:", &keys::random_32()),
            disco_key: String::new(),
            machine: String::new(),
            addresses: vec![format!("{}/32", addr)],
            allowed_ips: Some(allowed.into_iter().map(|s| s.to_string()).collect()),
            endpoints: None,
            legacy_derp: None,
            home_derp: Some(1),
            online: Some(true),
            last_seen: None,
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn exit_node_routing_rules() {
        let udp_std = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        udp_std.set_nonblocking(true).unwrap();
        let udp = Arc::new(UdpSocket::from_std(udp_std).unwrap());
        let (tx, _rx) = tokio::sync::mpsc::channel(4);
        let derp = Arc::new(DerpManager::new([3u8;32], 0, HashMap::new(), tx));
        let eng = Engine::new([1u8;32], [2u8;32], udp, derp, Arc::new(crate::netcheck::StunProber::new()));

        // Peer A: exit node with 0.0.0.0/0. Peer B: normal tailnet peer.
        let ex = mk_node(11, "vps-exit", "100.64.0.10", vec!["100.64.0.10/32", "0.0.0.0/0"]);
        let peer_b = mk_node(12, "home-server", "100.64.0.20", vec!["100.64.0.20/32"]);
        eng.update_peers(vec![ex.clone(), peer_b.clone()]);

        // Without exit node chosen: tailnet IPs reachable, public internet NOT routed.
        assert!(eng.has_route_to("100.64.0.20".parse().unwrap()));
        assert!(!eng.has_route_to("1.1.1.1".parse().unwrap()));

        // Select exit node by short name "vps-exit".
        eng.set_exit_node(Some("vps-exit".to_string()));
        assert!(eng.has_route_to("1.1.1.1".parse().unwrap()));
        assert!(eng.active_exit_node_peer().is_some());
        // Tailnet peer IP must still go direct to peer_b (not exit node)!
        let peer_for_b = eng.find_peer_for_ip("100.64.0.20".parse().unwrap()).unwrap();
        assert_eq!(peer_for_b.id, 12);
        // Public internet must route to exit node peer 11.
        let peer_for_web = eng.find_peer_for_ip("1.1.1.1".parse().unwrap()).unwrap();
        assert_eq!(peer_for_web.id, 11);

        // A peer without Exit node advertisement must not route public internet traffic.
        eng.set_exit_node(Some("home-server".to_string()));
        assert!(!eng.has_route_to("1.1.1.1".parse().unwrap()));
        assert!(eng.active_exit_node_peer().is_none());

        // Disable exit node -> public internet unrouted again.
        eng.set_exit_node(None);
        assert!(!eng.has_route_to("1.1.1.1".parse().unwrap()));
        assert!(eng.has_route_to("100.64.0.20".parse().unwrap()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn icmp_checksum_valid() {
        let pkt = build_icmp_echo_request(Ipv4Addr::new(100, 64, 0, 1), Ipv4Addr::new(100, 64, 0, 2), 7, 1, 16);
        assert_eq!(internet_checksum(&pkt[..20]), 0);
        assert_eq!(internet_checksum(&pkt[20..]), 0);
    }
}
