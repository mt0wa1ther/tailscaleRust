use crate::wg_engine::Engine;
use anyhow::{anyhow, bail, Context, Result};
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, PacketMeta, RxToken, TxToken};
use smoltcp::socket::tcp::{self, SocketBuffer};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint, IpListenEndpoint};
use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

struct PumpDevice<'a> {
    rx: &'a mut VecDeque<Vec<u8>>,
    tx: &'a mut Vec<Vec<u8>>,
}

struct DevRx(Vec<u8>);
impl RxToken for DevRx {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
    fn meta(&self) -> PacketMeta {
        PacketMeta::default()
    }
}

struct DevTx<'a> {
    out: &'a mut Vec<Vec<u8>>,
}
impl<'a> TxToken for DevTx<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let r = f(&mut buf);
        self.out.push(buf);
        r
    }
}

impl<'a> Device for PumpDevice<'a> {
    type RxToken<'b> = DevRx where Self: 'b;
    type TxToken<'b> = DevTx<'b> where Self: 'b;

    fn receive(&mut self, _timestamp: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        self.rx.pop_front().map(|pkt| (DevRx(pkt), DevTx { out: self.tx }))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(DevTx { out: self.tx })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = 1280;
        caps.max_burst_size = Some(64);
        caps
    }
}

struct NetInner {
    iface: Interface,
    sockets: SocketSet<'static>,
    dev_rx: VecDeque<Vec<u8>>,
    dev_tx: Vec<Vec<u8>>,
    start: Instant,
    self_v4: Ipv4Addr,
}

impl NetInner {
    fn poll_out(&mut self) -> Vec<Vec<u8>> {
        let now = SmolInstant::from_millis(self.start.elapsed().as_millis() as i64);
        let NetInner { iface, sockets, dev_rx, dev_tx, .. } = self;
        let mut dev = PumpDevice { rx: dev_rx, tx: dev_tx };
        iface.poll(now, &mut dev, sockets);
        std::mem::take(dev_tx)
    }
}

#[derive(Clone)]
pub struct Netstack {
    inner: Arc<Mutex<NetInner>>,
}

impl Netstack {
    pub fn new(self_v4: Ipv4Addr) -> Self {
        let mut cfg = Config::new(HardwareAddress::Ip);
        cfg.random_seed = rand::random::<u64>();
        let start = Instant::now();
        let now = SmolInstant::from_millis(0);
        let mut dummy_rx = VecDeque::new();
        let mut dummy_tx = Vec::new();
        let mut dev = PumpDevice { rx: &mut dummy_rx, tx: &mut dummy_tx };
        let mut iface = Interface::new(cfg, &mut dev, now);
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(self_v4), 32));
        });
        iface.routes_mut().add_default_ipv4_route(Ipv4Addr::new(100, 64, 0, 1)).ok();
        Self {
            inner: Arc::new(Mutex::new(NetInner {
                iface,
                sockets: SocketSet::new(Vec::new()),
                dev_rx: VecDeque::new(),
                dev_tx: Vec::new(),
                start,
                self_v4,
            })),
        }
    }

    fn poll(&self) -> Vec<Vec<u8>> {
        let mut inner = self.inner.lock().unwrap();
        inner.poll_out()
    }

    fn open_tcp(&self, dest: SocketAddr) -> Result<SocketHandle> {
        let mut guard = self.inner.lock().unwrap();
        let inner = &mut *guard;
        // Large receive window (window scaling enabled automatically for >64 KiB buffers)
        // so high-RTT exit-node paths are not throughput-limited to ~64 KiB / RTT.
        let rx_buf = SocketBuffer::new(vec![0u8; 1024 * 1024]);
        let tx_buf = SocketBuffer::new(vec![0u8; 256 * 1024]);
        let mut sock = tcp::Socket::new(rx_buf, tx_buf);
        sock.set_nagle_enabled(false);
        sock.set_ack_delay(None);
        let handle = inner.sockets.add(sock);
        let lport: u16 = rand::Rng::gen_range(&mut rand::thread_rng(), 32768..60000);
        let s = inner.sockets.get_mut::<tcp::Socket>(handle);
        let local_ip: IpAddress = IpAddress::Ipv4(inner.self_v4);
        let local_ep = IpListenEndpoint { addr: Some(local_ip), port: lport };
        let remote_ep = IpEndpoint { addr: IpAddress::from(dest.ip()), port: dest.port() };
        s.connect(inner.iface.context(), remote_ep, local_ep)
            .map_err(|e| anyhow!("smoltcp TCP connect failed: {:?}", e))?;
        Ok(handle)
    }

    fn remove_socket(&self, handle: SocketHandle) {
        let mut inner = self.inner.lock().unwrap();
        inner.sockets.remove(handle);
    }

    pub async fn poll_and_send(&self, engine: &Engine) {
        let out = self.poll();
        for pkt in out {
            engine.send_ip_packet(&pkt).await;
        }
    }

    pub fn spawn_pump(&self, engine: Arc<Engine>) {
        let ns = self.clone();
        tokio::spawn(async move {
            loop {
                {
                    let mut inner = ns.inner.lock().unwrap();
                    let mut inq = engine.inbound_ip.lock().unwrap();
                    while let Some(pkt) = inq.pop_front() {
                        if pkt.len() >= 20 && pkt[0] >> 4 == 4 {
                            inner.dev_rx.push_back(pkt);
                        }
                    }
                    drop(inq);
                }
                ns.poll_and_send(&engine).await;
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_millis(4)) => {}
                    _ = engine.netstack_notify.notified() => {}
                }
            }
        });
    }
}

pub async fn serve_socks5(engine: Arc<Engine>, ns: Netstack, bind: SocketAddr) -> Result<()> {
    let listener = TcpListener::bind(bind).await.context("SOCKS5 bind failed")?;
    let local = listener.local_addr()?;
    eprintln!("SOCKS5 proxy listening on socks5h://127.0.0.1:{}", local.port());
    eprintln!("Use it for tailnet services, e.g.: curl --socks5-hostname 127.0.0.1:{} http://<peer-tailnet-ip>/", local.port());
    loop {
        let (stream, _) = listener.accept().await?;
        let eng = engine.clone();
        let ns_c = ns.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_socks5_client(eng, ns_c, stream).await {
                tracing::debug!(error = %e, "SOCKS5 connection closed");
            }
        });
    }
}

async fn handle_socks5_client(engine: Arc<Engine>, ns: Netstack, mut stream: TcpStream) -> Result<()> {
    stream.set_nodelay(true).ok();
    let mut buf = [0u8; 512];
    // Greeting
    stream.read_exact(&mut buf[..2]).await?;
    if buf[0] != 5 {
        bail!("not a SOCKS5 client");
    }
    let nmethods = buf[1] as usize;
    stream.read_exact(&mut buf[..nmethods]).await?;
    stream.write_all(&[5, 0]).await?;

    // Request: VER CMD RSV ATYP
    stream.read_exact(&mut buf[..4]).await?;
    let cmd = buf[1];
    let atyp = buf[3];
    if cmd != 1 {
        // Only CONNECT supported
        stream.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        bail!("only SOCKS5 CONNECT supported");
    }
    let dest_ip: IpAddr = match atyp {
        1 => {
            stream.read_exact(&mut buf[..4]).await?;
            IpAddr::V4(Ipv4Addr::new(buf[0], buf[1], buf[2], buf[3]))
        }
        4 => {
            stream.read_exact(&mut buf[..16]).await?;
            let mut a = [0u8; 16];
            a.copy_from_slice(&buf[..16]);
            IpAddr::V6(a.into())
        }
        3 => {
            stream.read_exact(&mut buf[..1]).await?;
            let len = buf[0] as usize;
            stream.read_exact(&mut buf[..len]).await?;
            let domain = String::from_utf8_lossy(&buf[..len]).into_owned();
            resolve_domain(&engine, &domain).await?
        }
        _ => {
            stream.write_all(&[5, 8, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
            bail!("unsupported ATYP");
        }
    };
    stream.read_exact(&mut buf[..2]).await?;
    let port = u16::from_be_bytes([buf[0], buf[1]]);
    let dest = SocketAddr::new(dest_ip, port);


    if !engine.has_route_to(dest_ip) {
        // No tailnet route and no exit node selected -> immediate SOCKS5 "host unreachable".
        stream.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        bail!("нет маршрута Tailscale к {} (Exit node не выбран)", dest_ip);
    }
    let handle = match ns.open_tcp(dest) {
        Ok(h) => h,
        Err(e) => {
            stream.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
            return Err(e);
        }
    };

    // Wait for TCP Established
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut established = false;
    while Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(5)).await;
        ns.poll_and_send(&engine).await;
        let st = {
            let mut inner = ns.inner.lock().unwrap();
            inner.sockets.get_mut::<tcp::Socket>(handle).state()
        };
        if st == tcp::State::Established {
            established = true;
            break;
        }
        if st == tcp::State::Closed || st == tcp::State::CloseWait {
            break;
        }
    }
    if !established {
        ns.remove_socket(handle);
        stream.write_all(&[5, 6, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        bail!("TCP connect to {} timed out or refused", dest);
    }

    // SOCKS5 success reply (BND.ADDR 0.0.0.0, BND.PORT 0)
    stream.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;

    let mut pending_to_smoltcp: Vec<u8> = Vec::new();
    let mut to_local: Vec<u8> = Vec::new();
    let mut read_buf = vec![0u8; 16384];
    let mut local_eof = false;
    let mut close_sent = false;
    let mut idle = Instant::now();

    loop {
        tokio::select! {
            r = stream.read(&mut read_buf), if !local_eof => {
                match r {
                    Ok(0) => { local_eof = true; }
                    Ok(n) => { pending_to_smoltcp.extend_from_slice(&read_buf[..n]); idle = Instant::now(); }
                    Err(_) => break,
                }
            }
            _ = tokio::time::sleep(Duration::from_millis(3)) => {}
        }

        let mut closed = false;
        {
            let mut inner = ns.inner.lock().unwrap();
            let inner_ref = &mut *inner;
            let s = inner_ref.sockets.get_mut::<tcp::Socket>(handle);
            if !pending_to_smoltcp.is_empty() && s.can_send() {
                let chunk = pending_to_smoltcp.len().min(32768);
                match s.send_slice(&pending_to_smoltcp[..chunk]) {
                    Ok(n) => { pending_to_smoltcp.drain(..n); }
                    Err(_) => {}
                }
            }
            while s.can_recv() {
                let got: Vec<u8> = s.recv(|d| (d.len(), d.to_vec())).unwrap_or_default();
                if got.is_empty() { break; }
                to_local.extend_from_slice(&got);
                idle = Instant::now();
            }
            if local_eof && pending_to_smoltcp.is_empty() && !close_sent {
                s.close();
                close_sent = true;
            }
            if !s.is_open() {
                closed = true;
            }
        }

        if !to_local.is_empty() {
            stream.write_all(&to_local).await?;
            stream.flush().await?;
            to_local.clear();
        }

        if closed {
            break;
        }
        if idle.elapsed() > Duration::from_secs(300) {
            break;
        }
        ns.poll_and_send(&engine).await;
    }

    ns.remove_socket(handle);
    Ok(())
}

async fn resolve_domain(engine: &Engine, domain: &str) -> Result<IpAddr> {
    // Try MagicDNS name from peer list first (peer FQDN or short name).
    let statuses = engine.peer_statuses();
    let d = domain.trim_end_matches('.').to_lowercase();
    for p in &statuses {
        let full = p.name.to_lowercase();
        let short = full.split('.').next().unwrap_or("").to_string();
        if full == d || short == d {
            if let Some(ip) = p.ip {
                return Ok(ip);
            }
        }
    }
    // Standard DNS resolution for tailnet subnet-routed / exit-node IPs.
    let mut list = tokio::net::lookup_host((domain, 80)).await.context("DNS lookup failed")?;
    list.next().map(|sa| sa.ip()).ok_or_else(|| anyhow!("no IP for domain {}", domain))
}

