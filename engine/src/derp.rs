use crate::keys;
use crate::tailcfg::{DERPNode, DERPRegion};
use anyhow::{bail, Context, Result};
use std::collections::HashMap;
use std::io;
use std::sync::{Arc, RwLock};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

pub const FRAME_SERVER_KEY: u8 = 0x01;
pub const FRAME_CLIENT_INFO: u8 = 0x02;
pub const FRAME_SERVER_INFO: u8 = 0x03;
pub const FRAME_SEND_PACKET: u8 = 0x04;
pub const FRAME_RECV_PACKET: u8 = 0x05;
pub const FRAME_KEEP_ALIVE: u8 = 0x06;
pub const FRAME_NOTE_PREFERRED: u8 = 0x07;
pub const FRAME_PEER_GONE: u8 = 0x08;
pub const FRAME_PEER_PRESENT: u8 = 0x09;
pub const FRAME_PING: u8 = 0x12;
pub const FRAME_PONG: u8 = 0x13;

const DERP_MAGIC: &[u8; 8] = b"DERP\xF0\x9F\x94\x91"; // "DERP🔑"

pub fn node_stun_addr(node: &DERPNode) -> Option<(String, u16)> {
    if node.stun_port == Some(-1) {
        return None;
    }
    let port = node.stun_port.filter(|&p| p > 0).unwrap_or(3478) as u16;
    let host = if let Some(ip) = &node.ipv4 {
        if !ip.is_empty() {
            ip.clone()
        } else {
            node.host_name.clone()
        }
    } else {
        node.host_name.clone()
    };
    Some((host, port))
}

pub fn node_derp_port(node: &DERPNode) -> u16 {
    node.derp_port.filter(|&p| p > 0).unwrap_or(443) as u16
}

enum DerpCmd {
    Send { dst: [u8; 32], bytes: Vec<u8> },
}

pub struct DerpManager {
    node_priv: [u8; 32],
    node_pub: [u8; 32],
    home_region: i64,
    regions: Arc<RwLock<HashMap<i64, DERPRegion>>>,
    conns: Arc<tokio::sync::Mutex<HashMap<i64, mpsc::UnboundedSender<DerpCmd>>>>,
    rx_in: mpsc::Sender<(i64, [u8; 32], Vec<u8>)>,
}

impl DerpManager {
    pub fn new(
        node_priv: [u8; 32],
        home_region: i64,
        regions: HashMap<i64, DERPRegion>,
        rx_in: mpsc::Sender<(i64, [u8; 32], Vec<u8>)>,
    ) -> Self {
        Self {
            node_pub: keys::public_from_private(&node_priv),
            node_priv,
            home_region,
            regions: Arc::new(RwLock::new(regions)),
            conns: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
            rx_in,
        }
    }

    pub fn update_map(&self, derp_map: &crate::tailcfg::DERPMap) {
        let mut map = HashMap::new();
        for (k, v) in &derp_map.regions {
            let id = v.region_id.max(k.parse::<i64>().unwrap_or(0));
            map.insert(id, v.clone());
        }
        if !map.is_empty() {
            *self.regions.write().unwrap() = map;
        }
    }

    pub async fn send(&self, region_id: i64, dst_node_pub: [u8; 32], bytes: Vec<u8>) -> bool {
        if region_id == 0 || bytes.is_empty() {
            return false;
        }
        let sender = self.get_or_spawn_conn(region_id).await;
        sender.send(DerpCmd::Send { dst: dst_node_pub, bytes }).is_ok()
    }

    async fn get_or_spawn_conn(&self, region_id: i64) -> mpsc::UnboundedSender<DerpCmd> {
        let mut map = self.conns.lock().await;
        if let Some(tx) = map.get(&region_id) {
            if !tx.is_closed() {
                return tx.clone();
            }
        }
        let (tx, rx) = mpsc::unbounded_channel();
        let node_priv = self.node_priv;
        let node_pub = self.node_pub;
        let home = self.home_region;
        let regions = self.regions.clone();
        let rx_in = self.rx_in.clone();
        tokio::spawn(run_region_loop(region_id, regions, node_priv, node_pub, home, rx, rx_in));
        map.insert(region_id, tx.clone());
        tx
    }

    /// Connect immediately to home DERP region so peers can reach us right away.
    pub async fn ensure_home_connected(&self) {
        let _ = self.get_or_spawn_conn(self.home_region).await;
        // Give connection a brief head start to complete handshake.
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
}

async fn run_region_loop(
    region_id: i64,
    regions: Arc<RwLock<HashMap<i64, DERPRegion>>>,
    node_priv: [u8; 32],
    node_pub: [u8; 32],
    home_region: i64,
    mut cmd_rx: mpsc::UnboundedReceiver<DerpCmd>,
    rx_in: mpsc::Sender<(i64, [u8; 32], Vec<u8>)>,
) {
    let mut backoff = std::time::Duration::from_secs(1);
    loop {
        let node = {
            let map = regions.read().unwrap();
            map.get(&region_id).and_then(|r| {
                r.nodes.iter().find(|n| !n.host_name.is_empty() && n.host_name != "-").cloned().or_else(|| r.nodes.first().cloned())
            })
        };
        let Some(node) = node else {
            // Region removed or not in map yet.
            tokio::time::sleep(std::time::Duration::from_secs(10)).await;
            continue;
        };
        match connect_derp(&node, &node_priv, &node_pub).await {
            Ok(stream) => {
                tracing::info!(region = region_id, host = %node.host_name, "DERP connected");
                backoff = std::time::Duration::from_secs(1);
                if let Err(e) = run_derp_session(stream, region_id, node_priv, node_pub, home_region, &mut cmd_rx, &rx_in).await {
                    tracing::debug!(region = region_id, error = %e, "DERP session ended");
                } else {
                    tracing::info!(region = region_id, "DERP closed by peer");
                }
            }
            Err(e) => {
                tracing::debug!(region = region_id, error = %e, "DERP connect failed");
            }
        }
        // Drain stale commands queued while disconnected (avoid huge backlog on reconnect).
        while cmd_rx.try_recv().is_ok() {}
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(std::time::Duration::from_secs(30));
    }
}

async fn connect_derp(node: &DERPNode, node_priv: &[u8; 32], node_pub: &[u8; 32]) -> Result<Box<dyn DerpStream>> {
    let dial_host = node.host_name.clone();
    let tls_name = node.cert_name.as_deref().filter(|s| !s.is_empty() && !s.starts_with("sha256-")).unwrap_or(&node.host_name);
    let port = node_derp_port(node);
    let use_http = std::env::var_os("TS_DEBUG_DERPHTTP").is_some();
    let mut stream: Box<dyn DerpStream> = if use_http {
        let tcp = TcpStream::connect((dial_host.as_str(), port)).await?;
        Box::new(tcp)
    } else {
        Box::new(crate::tls::connect_tls_ex(&dial_host, port, tls_name, &["http/1.1"], node.insecure_for_tests).await?)
    };

    let req = format!(
        "GET /derp HTTP/1.1\r\nHost: {}\r\nUpgrade: DERP\r\nConnection: Upgrade\r\nUser-Agent: tailscale-rs/0.1.0\r\n\r\n",
        node.host_name
    );
    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;
    let hdr = read_headers(&mut stream).await?;
    let status_line = hdr.lines().next().unwrap_or("");
    if !status_line.contains("101") {
        bail!("DERP HTTP upgrade failed: {}", status_line);
    }

    // FrameServerKey
    let (t, body) = read_frame(&mut stream).await?;
    if t != FRAME_SERVER_KEY || body.len() < 40 || &body[..8] != DERP_MAGIC {
        bail!("invalid DERP server key frame (type={} len={})", t, body.len());
    }
    let mut server_pub = [0u8; 32];
    server_pub.copy_from_slice(&body[8..40]);

    // FrameClientInfo: 32B our node pub + seal_to(json)
    let client_info = serde_json::json!({
        "version": 2,
        "CanAckPings": true,
    });
    let json_bytes = serde_json::to_vec(&client_info)?;
    let sealed = keys::seal_to(node_priv, &server_pub, &json_bytes)?;
    let mut ci = Vec::with_capacity(32 + sealed.len());
    ci.extend_from_slice(node_pub);
    ci.extend_from_slice(&sealed);
    write_frame(&mut stream, FRAME_CLIENT_INFO, &ci).await?;

    // FrameServerInfo
    let (t2, body2) = tokio::time::timeout(std::time::Duration::from_secs(15), read_frame(&mut stream))
        .await
        .context("timeout waiting for DERP FrameServerInfo")??;
    if t2 != FRAME_SERVER_INFO {
        bail!("expected DERP FrameServerInfo, got frame type {}", t2);
    }
    let _ = keys::open_from(node_priv, &server_pub, &body2).ok(); // parse optional, server info not critical

    Ok(stream)
}

async fn run_derp_session(
    stream: Box<dyn DerpStream>,
    region_id: i64,
    _node_priv: [u8; 32],
    _node_pub: [u8; 32],
    home_region: i64,
    cmd_rx: &mut mpsc::UnboundedReceiver<DerpCmd>,
    rx_in: &mpsc::Sender<(i64, [u8; 32], Vec<u8>)>,
) -> Result<()> {
    let (mut net_r, mut net_w) = tokio::io::split(stream);
    let (tx_frames, mut rx_frames) = mpsc::unbounded_channel::<(u8, Vec<u8>)>();

    // Writer task
    let writer = tokio::spawn(async move {
        while let Some((typ, payload)) = rx_frames.recv().await {
            if write_frame(&mut net_w, typ, &payload).await.is_err() {
                break;
            }
            if net_w.flush().await.is_err() {
                break;
            }
        }
        let _ = net_w.shutdown().await;
    });

    // Mark preferred on our home region.
    if region_id == home_region {
        let _ = tx_frames.send((FRAME_NOTE_PREFERRED, vec![1u8]));
    }

    let result: Result<()> = async {
        loop {
            tokio::select! {
                cmd = cmd_rx.recv() => {
                    match cmd {
                        Some(DerpCmd::Send { dst, bytes }) => {
                            tracing::debug!(region = region_id, dst_len = bytes.len(), "DERP sending packet");
                            let mut buf = Vec::with_capacity(32 + bytes.len());
                            buf.extend_from_slice(&dst);
                            buf.extend_from_slice(&bytes);
                            if tx_frames.send((FRAME_SEND_PACKET, buf)).is_err() {
                                bail!("DERP writer closed");
                            }
                        }
                        None => return Ok(()),
                    }
                }
                fr = tokio::time::timeout(std::time::Duration::from_secs(150), read_frame(&mut net_r)) => {
                    let (typ, body) = match fr {
                        Ok(Ok(x)) => x,
                        Ok(Err(e)) => return Err(e.into()),
                        Err(_) => bail!("DERP read timeout (no keepalive in 150s)"),
                    };
                    tracing::debug!(region = region_id, typ = typ, len = body.len(), "DERP frame received");
                    match typ {
                        FRAME_RECV_PACKET => {
                            if body.len() >= 32 {
                                let mut src = [0u8; 32];
                                src.copy_from_slice(&body[..32]);
                                let pkt = body[32..].to_vec();
                                if rx_in.send((region_id, src, pkt)).await.is_err() {
                                    return Ok(());
                                }
                            }
                        }
                        FRAME_PING => {
                            let _ = tx_frames.send((FRAME_PONG, body));
                        }
                        FRAME_PEER_GONE => {
                            tracing::debug!(region = region_id, "DERP PeerGone");
                        }
                        FRAME_KEEP_ALIVE | FRAME_PEER_PRESENT | FRAME_NOTE_PREFERRED => {}
                        _ => {}
                    }
                }
            }
        }
    }
    .await;

    drop(tx_frames);
    writer.abort();
    result
}

fn write_frame_sync_buf(typ: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(typ);
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

async fn write_frame<W: AsyncWrite + Unpin>(w: &mut W, typ: u8, payload: &[u8]) -> io::Result<()> {
    let frame = write_frame_sync_buf(typ, payload);
    w.write_all(&frame).await
}

async fn read_frame<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<(u8, Vec<u8>)> {
    let mut hdr = [0u8; 5];
    r.read_exact(&mut hdr).await?;
    let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
    if len > 1 << 20 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "DERP frame too large"));
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body).await?;
    Ok((hdr[0], body))
}

async fn read_headers<S: AsyncRead + Unpin>(s: &mut S) -> Result<String> {
    let mut buf = Vec::with_capacity(512);
    let mut b = [0u8; 1];
    while buf.len() < 16384 {
        tokio::time::timeout(std::time::Duration::from_secs(15), s.read_exact(&mut b))
            .await
            .context("timeout reading DERP headers")??;
        buf.push(b[0]);
        if buf.ends_with(b"\r\n\r\n") {
            return String::from_utf8(buf).context("non-utf8 DERP headers");
        }
    }
    bail!("DERP headers too large");
}

trait DerpStream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> DerpStream for T {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derp_frame_bytes() {
        let f = write_frame_sync_buf(FRAME_SEND_PACKET, b"abc");
        assert_eq!(f, vec![0x04, 0, 0, 0, 3, b'a', b'b', b'c']);
        assert_eq!(DERP_MAGIC.len(), 8);
    }
}
