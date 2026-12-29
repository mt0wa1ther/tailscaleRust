use crate::control::{ControlClient, MapStream};
use crate::derp::DerpManager;
use crate::keys;
use crate::netcheck::StunProber;
use crate::netstack::{serve_socks5, Netstack};
use crate::state::PersistState;
use crate::tailcfg::{MapResponse, Node};
use crate::wg_engine::{spawn_timer_loop, Engine};
use anyhow::{anyhow, bail, Context, Result};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;

pub struct SessionOpts {
    pub server_url: String,
    pub authkey: Option<String>,
    pub hostname: String,
    pub state_path: PathBuf,
    pub socks5_port: Option<u16>,
    pub on_event: Option<std::sync::Arc<dyn Fn(SessionEvent) + Send + Sync>>,
    pub exit_node: Option<String>,
}

#[derive(Debug, Clone)]
pub enum SessionEvent {
    AuthUrl(String),
    Log(String),
    Connected,
}

pub struct ConnectedSession {
    pub engine: Arc<Engine>,
    pub self_node: Node,
    pub login_name: Option<String>,
}

fn emit_log(opts: &SessionOpts, msg: &str) {
    if let Some(cb) = &opts.on_event {
        cb(SessionEvent::Log(msg.to_string()));
    } else {
        eprintln!("{msg}");
    }
}

fn emit(opts: &SessionOpts, ev: SessionEvent) {
    if let Some(cb) = &opts.on_event {
        cb(ev);
    } else if let SessionEvent::Log(msg) = ev {
        emit_log(opts, &format!("{}", msg));
    }
}

pub async fn connect_session(opts: &SessionOpts, wait_for_login: bool) -> Result<ConnectedSession> {
    let mut state = match PersistState::load(&opts.state_path)? {
        Some(mut st) => {
            st.server_url = opts.server_url.clone();
            st.hostname = opts.hostname.clone();
            st
        }
        None => PersistState::new(&opts.server_url, &opts.hostname),
    };
    state.save(&opts.state_path)?;

    let machine_priv = state.machine_priv();
    let client = match ControlClient::new(&opts.server_url, machine_priv).await {
        Ok(c) => Arc::new(c),
        Err(e) => return Err(e),
    };

    // Bind magicsock-like UDP socket for WireGuard and STUN.
    let udp_std = std::net::UdpSocket::bind("0.0.0.0:41641").or_else(|_| std::net::UdpSocket::bind("0.0.0.0:0"))?;
    udp_std.set_nonblocking(true)?;
    let udp = Arc::new(UdpSocket::from_std(udp_std)?);

    // STUN/endpoint discovery happens before the full WireGuard Engine starts, so run a
    // lightweight UDP responder during registration/map setup. Without this, STUN replies
    // were never read, leaving us with LAN-only endpoints and fallback home DERP region 1.
    let stun_prober = Arc::new(StunProber::new());
    let stun_udp = udp.clone();
    let stun_prober_bg = stun_prober.clone();
    let stun_responder = tokio::spawn(async move {
        let mut buf = vec![0u8; 2048];
        loop {
            match stun_udp.recv_from(&mut buf).await {
                Ok((n, src)) => {
                    let pkt = &buf[..n];
                    if crate::stun::is_stun(pkt) {
                        if let Some(tx) = crate::stun::parse_binding_request(pkt) {
                            let resp = crate::stun::response(&tx, src);
                            let _ = stun_udp.send_to(&resp, src).await;
                        } else {
                            let _ = stun_prober_bg.handle_packet(pkt);
                        }
                    }
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
            }
        }
    });

    // Initial STUN discovery for endpoints (also re-probed once DERP map arrives).
    let initial_stun_targets = vec![
        ("derp1.tailscale.com".to_string(), 3478),
        ("stun.cloudflare.com".to_string(), 3478),
        ("stun.l.google.com".to_string(), 19302),
    ];
    let mut ext_eps = stun_prober.discover_endpoints(&udp, &initial_stun_targets).await;
    let mut endpoints_str: Vec<String> = ext_eps.iter().map(|s| s.to_string()).collect();

    let node_priv = state.node_priv();
    let disco_priv = state.disco_priv();
    let preferred_derp = state.preferred_derp;

    let mut rr = client.register(&node_priv, &opts.hostname, opts.authkey.as_deref(), preferred_derp, &state.backend_log_id).await?;
    if rr.node_key_expired {
        let new_np = keys::generate_private_key();
        state.node_private = hex::encode(new_np);
        state.save(&opts.state_path)?;
        rr = client.register(&state.node_priv(), &opts.hostname, opts.authkey.as_deref(), preferred_derp, &state.backend_log_id).await?;
    }

    if !rr.error.is_empty() {
        bail!("registration failed: {}", rr.error);
    }

    if !rr.auth_url.is_empty() {
        emit(opts, SessionEvent::AuthUrl(rr.auth_url.clone()));
        emit_log(opts, "Требуется вход в Google — получена ссылка авторизации");
        emit_log(opts, &format!("Ссылка входа: {}", rr.auth_url));
        emit_log(opts, "Ждём завершения входа в браузере...");

        if !wait_for_login {
            bail!("node is not logged in yet; complete login at {}", rr.auth_url);
        }

        // Poll until authorized by opening a non-stream map or re-registering.
        let start = std::time::Instant::now();
        let mut last_reg = std::time::Instant::now();
        let mut current_auth_url = rr.auth_url.clone();
        loop {
            tokio::time::sleep(Duration::from_millis(2500)).await;
            if start.elapsed() > Duration::from_secs(20 * 60) {
                bail!("login timed out after 20 minutes");
            }
            match probe_map_stream(&client, &node_priv, &disco_priv, &endpoints_str, &opts.hostname, preferred_derp, &state.backend_log_id).await {
                Ok(Some(_m)) => {
                    emit_log(opts, "Вход подтверждён сервером!");
                    break;
                }
                Ok(_) => {
                    // Node still unauthorized; refresh register every ~45s for a fresh AuthURL.
                    if last_reg.elapsed() > Duration::from_secs(45) {
                        if let Ok(r2) = client.register(&node_priv, &opts.hostname, opts.authkey.as_deref(), preferred_derp, &state.backend_log_id).await {
                            if !r2.auth_url.is_empty() && r2.auth_url != current_auth_url {
                                current_auth_url = r2.auth_url;
                                emit(opts, SessionEvent::AuthUrl(current_auth_url.clone()));
                        emit_log(opts, "Ссылка входа обновлена");
                                last_reg = std::time::Instant::now();
                            }
                        }
                    }
                }
                Err(e) => {
                    if last_reg.elapsed() > Duration::from_secs(45) {
                        if let Ok(r2) = client.register(&node_priv, &opts.hostname, opts.authkey.as_deref(), preferred_derp, &state.backend_log_id).await {
                            if !r2.auth_url.is_empty() && r2.auth_url != current_auth_url {
                                current_auth_url = r2.auth_url;
                                emit(opts, SessionEvent::AuthUrl(current_auth_url.clone()));
                        emit_log(opts, "Ссылка входа обновлена");
                            }
                            last_reg = std::time::Instant::now();
                        }
                    } else {
                        tracing::debug!(error = %e, "login still pending");
                    }
                }
            }
        }
        if let Some(l) = rr.login {
            if !l.login_name.is_empty() {
                state.user_login = Some(l.login_name);
                state.save(&opts.state_path)?;
            }
        }
    }

    // Open primary streaming map session to get initial full map + peers + DERP map, and keep it open for updates.
    let mut main_stream = client.map_stream(&node_priv, &disco_priv, &endpoints_str, &opts.hostname, preferred_derp, &state.backend_log_id).await?;
    let mut initial_map: MapResponse = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            match main_stream.next_map().await {
                Ok(Some(m)) => break Ok(m),
                Ok(None) => break Err(anyhow!("map stream closed before initial map")),
                Err(e) => break Err(e),
            }
        }
    }).await.context("timeout waiting for initial MapResponse")??;
    let mut merged_peers: HashMap<i64, Node> = HashMap::new();
    if let Some(ps) = &initial_map.peers {
        for n in ps { merged_peers.insert(n.id, n.clone()); }
    }
    if let Some(ch) = &initial_map.peers_changed {
        for n in ch { merged_peers.insert(n.id, n.clone()); }
    }
    let mut removed_ids: std::collections::HashSet<i64> = initial_map.peers_removed.clone().unwrap_or_default().into_iter().collect();
    let burst_deadline = std::time::Instant::now() + Duration::from_secs(3);
    loop {
        let remaining = burst_deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() { break; }
        match tokio::time::timeout(remaining, main_stream.next_map()).await {
            Ok(Ok(Some(m))) => {
                if let Some(n) = m.node { initial_map.node = Some(n); }
                if let Some(dm) = m.derp_map { initial_map.derp_map = Some(dm); }
                if let Some(ps) = &m.peers {
                    if !ps.is_empty() {
                        merged_peers.clear();
                        for n in ps { merged_peers.insert(n.id, n.clone()); }
                    }
                }
                if let Some(ch) = m.peers_changed {
                    for n in ch { merged_peers.insert(n.id, n.clone()); }
                }
                if let Some(rem) = m.peers_removed {
                    for id in rem { removed_ids.insert(id); }
                }
            }
            Ok(Ok(None)) | Err(_) => break,
            Ok(Err(_)) => break,
        }
    }
    let mut merged_vec: Vec<Node> = merged_peers.into_values().collect();
    merged_vec.retain(|n| !removed_ids.contains(&n.id));
    initial_map.peers = Some(merged_vec);
    initial_map.peers_changed = None;
    initial_map.peers_removed = None;
    let self_node = initial_map.node.clone().ok_or_else(|| anyhow!("control plane returned map without self Node"))?;

    // Re-run STUN against DERPMap servers and pick closest home DERP region.
    if let Some(dm) = &initial_map.derp_map {
        let targets: Vec<(String, u16)> = dm.regions.values()
            .flat_map(|r| r.nodes.iter())
            .filter_map(crate::derp::node_stun_addr)
            .take(20)
            .collect();
        let new_eps = stun_prober.discover_endpoints(&udp, &targets).await;
        for ep in new_eps {
            if !ext_eps.contains(&ep) {
                ext_eps.push(ep);
            }
        }
        endpoints_str = ext_eps.iter().map(|s| s.to_string()).collect();
        let home = stun_prober.choose_home_region(&udp, &Some(dm.clone())).await;
        if home > 0 {
            state.preferred_derp = Some(home);
        }
    }
    let home_derp = state.preferred_derp.or(initial_map.node.as_ref().map(|n| n.home_derp_id())).unwrap_or(0);
    state.save(&opts.state_path)?;

    // Advertise refined endpoints + PreferredDERP to control plane via lite update (HTTP 200, empty body).
    let _ = client.map_once(&node_priv, &disco_priv, &endpoints_str, &opts.hostname, Some(home_derp).filter(|&h| h > 0), &state.backend_log_id, true).await;

    let derp_map: HashMap<i64, crate::tailcfg::DERPRegion> = initial_map.derp_map.as_ref().map(|dm| {
        dm.regions.iter().filter_map(|(k, v)| {
            let id = if v.region_id != 0 { v.region_id } else { k.parse::<i64>().unwrap_or(0) };
            if id != 0 { Some((id, v.clone())) } else { None }
        }).collect()
    }).unwrap_or_default();

    let (derp_rx_tx, derp_rx) = tokio::sync::mpsc::channel(256);
    let derp_mgr = Arc::new(DerpManager::new(node_priv, home_derp, derp_map, derp_rx_tx));

    let engine = Engine::new(node_priv, disco_priv, udp, derp_mgr.clone(), stun_prober);
    engine.set_home_derp(home_derp);
    engine.set_endpoints_cache(ext_eps);
    engine.update_self(&initial_map.node.clone().unwrap_or(self_node.clone()));
    engine.update_peers(initial_map.peers.clone().unwrap_or_default());
    engine.set_exit_node(opts.exit_node.clone());

    derp_mgr.ensure_home_connected().await;
    stun_responder.abort();
    let _ = stun_responder.await;
    engine.start_io().await;
    let e_for_derp = engine.clone();
    tokio::spawn(async move { e_for_derp.handle_derp_recv(derp_rx).await });
    spawn_timer_loop(engine.clone());

    // Userspace netstack + optional SOCKS5 proxy.
    if let Some(self_v4) = self_node.primary_ipv4() {
        let ns = Netstack::new(self_v4);
        ns.spawn_pump(engine.clone());
        if let Some(port) = opts.socks5_port {
            let bind: SocketAddr = (std::net::Ipv4Addr::LOCALHOST, port).into();
            let e = engine.clone();
            tokio::spawn(async move {
                if let Err(err) = serve_socks5(e, ns, bind).await {
                    tracing::error!(error = %err, "SOCKS5 server failed");
                }
            });
        }
    }

    // Background streaming map updates + control ping responses.
    let client_bg = client.clone();
    let eng_bg = engine.clone();
    let state_bg = state.clone();
    let opts_bg = SessionOpts {
        server_url: opts.server_url.clone(),
        authkey: opts.authkey.clone(),
        hostname: opts.hostname.clone(),
        state_path: opts.state_path.clone(),
        socks5_port: opts.socks5_port,
        on_event: None,
        exit_node: None,
    };
    tokio::spawn(async move {
        let mut backoff = Duration::from_secs(1);
        let mut next_stream: Option<MapStream> = Some(main_stream);
        loop {
            let h = state_bg.preferred_derp.filter(|&x| x > 0);
            let eps: Vec<String> = eng_bg.endpoints_cached().iter().map(|s| s.to_string()).collect();
            let conn_res = match next_stream.take() {
                Some(ms) => Ok(ms),
                None => client_bg.map_stream(&node_priv, &disco_priv, &eps, &opts_bg.hostname, h, &state_bg.backend_log_id).await,
            };
            match conn_res {
                Ok(mut ms) => {
                    backoff = Duration::from_secs(1);
                    loop {
                        match tokio::time::timeout(Duration::from_secs(150), ms.next_map()).await {
                            Ok(Ok(Some(m))) => {
                                if let Some(pr) = &m.ping_request {
                                    answer_control_ping(&client_bg, &state_bg, &node_priv, &disco_priv, &opts_bg, &eng_bg, pr).await;
                                }
                                if let Some(dm) = &m.derp_map {
                                    eng_bg.derp.update_map(dm);
                                }
                                if let Some(n) = &m.node {
                                    eng_bg.update_self(n);
                                }
                                eng_bg.apply_map_peers(m.peers.clone(), m.peers_changed.clone(), m.peers_removed.clone());
                            }
                            Ok(Ok(None)) => break, // stream ended
                            Ok(Err(err)) => {
                                tracing::debug!(error = %err, "map stream error, reconnecting");
                                break;
                            }
                            Err(_) => {
                                tracing::debug!("map stream watchdog timeout, reconnecting");
                                break;
                            }
                        }
                    }
                }
                Err(e) => {
                    tracing::debug!(error = %e, "map stream connect failed");
                }
            }
            tokio::time::sleep(backoff).await;
            backoff = (backoff * 2).min(Duration::from_secs(30));
        }
    });

    let login_name = state.user_login.clone();
    emit(opts, SessionEvent::Connected);
    Ok(ConnectedSession {
        engine,
        self_node,
        login_name,
    })
}

async fn answer_control_ping(
    _client: &Arc<ControlClient>,
    _state: &PersistState,
    _node_priv: &[u8; 32],
    _disco_priv: &[u8; 32],
    _opts: &SessionOpts,
    _engine: &Arc<Engine>,
    pr: &crate::tailcfg::PingRequest,
) {
    if pr.url.is_empty() {
        return;
    }
    if pr.url_is_noise {
        // Noise-internal control ping: respond over a Noise HTTP/2 GET/HEAD? Only needed for c2n;
        // basic HEAD over plain HTTP below for URLIsNoise=false is standard.
        return;
    }
    let url = pr.url.clone();
    let types = pr.types.clone();
    tokio::spawn(async move {
        let c = reqwest::Client::builder().timeout(Duration::from_secs(15)).build();
        if let Ok(c) = c {
            if types.is_empty() {
                let _ = c.head(&url).send().await;
            } else {
                // Send POST for typed pings (server treats receipt as proof of connectivity).
                let _ = c.post(&url).body("").send().await;
            }
        }
    });
}

async fn probe_map_stream(client: &Arc<ControlClient>, node_priv: &[u8; 32], disco_priv: &[u8; 32], endpoints: &[String], hostname: &str, preferred_derp: Option<i64>, log_id: &str) -> Result<Option<MapResponse>> {
    match client.map_stream(node_priv, disco_priv, endpoints, hostname, preferred_derp, log_id).await {
        Ok(mut ms) => {
            match tokio::time::timeout(Duration::from_secs(15), async {
                loop {
                    match ms.next_map().await {
                        Ok(Some(m)) => break Ok(Some(m)),
                        Ok(None) => break Ok(None),
                        Err(e) => break Err(e),
                    }
                }
            }).await {
                Ok(r) => r,
                Err(_) => Ok(None),
            }
        }
        Err(e) => Err(e),
    }
}
