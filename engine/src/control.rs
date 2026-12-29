use crate::keys;
use crate::noise;
use crate::tailcfg::*;
use anyhow::{anyhow, bail, Context, Result};
use base64::Engine;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::{Request, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

pub struct ControlClient {
    pub server_url: String,
    pub server_host: String,
    pub server_port: u16,
    pub use_tls: bool,
    pub machine_priv: [u8; 32],
    pub server_noise_pub: [u8; 32],
    pub reqwest: reqwest::Client,
}

struct NoiseHttp2 {
    send_req: hyper::client::conn::http2::SendRequest<Full<Bytes>>,
}

impl NoiseHttp2 {
    async fn post(&mut self, host: &str, path: &str, body: Vec<u8>, lb_key: Option<&str>) -> Result<hyper::Response<Incoming>> {
        let uri = format!("https://{}{}", host, path);
        let mut b = Request::builder()
            .method("POST")
            .uri(&uri)
            .header("content-type", "application/json")
            .header("user-agent", "tailscale-rs/0.1.0");
        if let Some(lb) = lb_key {
            if !lb.is_empty() {
                b = b.header(LB_HEADER, lb);
            }
        }
        let req = b.body(Full::new(Bytes::from(body)))?;
        let resp = self.send_req.send_request(req).await.map_err(|e| anyhow!("HTTP/2 request failed: {e:?} ({e})"))?;
        Ok(resp)
    }
}

impl ControlClient {
    pub async fn new(server_url: &str, machine_priv: [u8; 32]) -> Result<Self> {
        let base = server_url.trim_end_matches('/').to_string();
        let parsed = url::Url::parse(&base).context("invalid server URL")?;
        let server_host = parsed.host_str().context("server URL has no host")?.to_string();
        let use_tls = parsed.scheme() == "https";
        let server_port = parsed.port_or_known_default().unwrap_or(if use_tls { 443 } else { 80 });

        let reqwest_client = reqwest::Client::builder()
            .use_rustls_tls()
            .http1_only()
            .timeout(std::time::Duration::from_secs(20))
            .build()?;

        let mut this = Self {
            server_url: base,
            server_host,
            server_port,
            use_tls,
            machine_priv,
            server_noise_pub: [0u8; 32],
            reqwest: reqwest_client,
        };
        this.server_noise_pub = this.fetch_server_key().await?;
        Ok(this)
    }

    async fn fetch_server_key(&self) -> Result<[u8; 32]> {
        let url = format!("{}/key?v={}", self.server_url, CAPVER);
        let resp = self.reqwest.get(&url).send().await.context("GET /key failed")?;
        let status = resp.status();
        let text = resp.text().await?;
        if !status.is_success() {
            bail!("GET /key returned HTTP {}: {}", status, &text[..text.len().min(200)]);
        }
        let v: serde_json::Value = serde_json::from_str(&text).context("parsing /key JSON")?;
        let pk_str = v.get("publicKey").or_else(|| v.get("PublicKey")).and_then(|x| x.as_str()).context("/key JSON has no publicKey")?;
        keys::parse_hex_key(pk_str, "mkey:").context("invalid PublicKey mkey hex")
    }

    async fn connect_base_stream(&self) -> Result<Box<dyn AsyncStream>> {
        if self.use_tls {
            let tls = crate::tls::connect_tls(&self.server_host, self.server_port, &["http/1.1"]).await?;
            Ok(Box::new(tls))
        } else {
            let tcp = TcpStream::connect((self.server_host.as_str(), self.server_port)).await?;
            tcp.set_nodelay(true).ok();
            Ok(Box::new(tcp))
        }
    }

    async fn open_noise_http2(&self) -> Result<NoiseHttp2> {
        let mut stream = self.connect_base_stream().await?;
        let (hs, init) = noise::InitiatorHandshake::new(&self.machine_priv, &self.server_noise_pub, CAPVER as u16)?;
        let b64 = base64::engine::general_purpose::STANDARD.encode(init);
        let req = format!(
            "POST /ts2021 HTTP/1.1\r\nHost: {}\r\nUpgrade: tailscale-control-protocol\r\nConnection: upgrade\r\nX-Tailscale-Handshake: {}\r\nUser-Agent: tailscale-rs/0.1.0\r\n\r\n",
            self.server_host, b64
        );
        stream.write_all(req.as_bytes()).await.context("writing HTTP upgrade")?;
        stream.flush().await.ok();

        let headers = read_http_headers(&mut stream).await?;
        let mut lines = headers.split("\r\n");
        let status_line = lines.next().unwrap_or("");
        let code = status_line.split_whitespace().nth(1).and_then(|s| s.parse::<u16>().ok()).unwrap_or(0);
        if code != 101 {
            bail!("Noise HTTP upgrade expected 101, got '{}'", status_line);
        }

        let resp_msg = noise::read_response_message(&mut stream).await?;
        let (tx_key, rx_key) = hs.finish(&resp_msg)?;
        let mut duplex = noise::spawn_noise_transport(stream, tx_key, rx_key);
        // Strip optional EarlyNoise block ("\xff\xff\xffTS" + 4B BE len + JSON) before HTTP/2,
        // or prepend the 9 bytes back if the server started HTTP/2 directly.
        let mut nine = [0u8; 9];
        tokio::time::timeout(std::time::Duration::from_secs(15), duplex.read_exact(&mut nine))
            .await
            .context("timeout waiting for initial HTTP/2 / EarlyNoise bytes from server")??;
        let mut leftover = Vec::new();
        if nine[..5] == *b"\xff\xff\xffTS" {
            let ep_len = u32::from_be_bytes([nine[5], nine[6], nine[7], nine[8]]) as usize;
            if ep_len > 10 << 20 {
                bail!("early noise payload too large: {}", ep_len);
            }
            let mut payload = vec![0u8; ep_len];
            tokio::time::timeout(std::time::Duration::from_secs(15), duplex.read_exact(&mut payload))
                .await
                .context("timeout reading EarlyNoise payload")??;
        } else {
            leftover.extend_from_slice(&nine);
        }
        let stream = PrefixedDuplex { prefix: leftover, pos: 0, inner: duplex };
        let io = TokioIo::new(stream);
        let (send_req, conn) = hyper::client::conn::http2::handshake(TokioExecutor::new(), io)
            .await
            .context("HTTP/2 handshake inside Noise failed")?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        Ok(NoiseHttp2 { send_req })
    }

    pub async fn register(&self, node_priv: &[u8; 32], hostname: &str, auth_key: Option<&str>, preferred_derp: Option<i64>, backend_log_id: &str) -> Result<RegisterResponse> {
        let node_pub = keys::public_from_private(node_priv);
        let hi = build_hostinfo(hostname, preferred_derp, backend_log_id);
        let req = RegisterRequest {
            version: CAPVER,
            node_key: keys::prefixed_hex("nodekey:", &node_pub),
            old_node_key: None,
            auth: auth_key.filter(|k| !k.is_empty()).map(|k| RegisterAuth { auth_key: k.to_string() }),
            followup: String::new(),
            hostinfo: hi,
            ephemeral: false,
        };
        let body = serde_json::to_vec(&req)?;
        let mut nc = self.open_noise_http2().await?;
        let mut resp = nc.post(&self.server_host, "/machine/register", body, Some(&req.node_key)).await?;
        let status = resp.status();
        let data = resp.body_mut().collect().await?.to_bytes();
        if status != StatusCode::OK {
            bail!("register HTTP {}: {}", status, String::from_utf8_lossy(&data[..data.len().min(400)]));
        }
        let rr: RegisterResponse = serde_json::from_slice(&data).with_context(|| format!("decoding RegisterResponse: {}", String::from_utf8_lossy(&data[..data.len().min(400)])))?;
        if !rr.error.is_empty() {
            bail!("control plane error on register: {}", rr.error);
        }
        Ok(rr)
    }

    pub async fn map_once(&self, node_priv: &[u8; 32], disco_priv: &[u8; 32], endpoints: &[String], hostname: &str, preferred_derp: Option<i64>, backend_log_id: &str, omit_peers: bool) -> Result<MapResponse> {
        let node_pub = keys::public_from_private(node_priv);
        let disco_pub = keys::public_from_private(disco_priv);
        let req = MapRequest {
            version: CAPVER,
            compress: "zstd".to_string(),
            keep_alive: false,
            node_key: keys::prefixed_hex("nodekey:", &node_pub),
            disco_key: Some(keys::prefixed_hex("discokey:", &disco_pub)),
            endpoints: endpoints.to_vec(),
            stream: false,
            omit_peers,
            hostinfo: Some(build_hostinfo(hostname, preferred_derp, backend_log_id)),
        };
        let body = serde_json::to_vec(&req)?;
        let mut nc = self.open_noise_http2().await?;
        let mut resp = nc.post(&self.server_host, "/machine/map", body, Some(&req.node_key)).await?;
        let status = resp.status();
        let raw = resp.body_mut().collect().await?.to_bytes();
        if status != StatusCode::OK {
            bail!("map HTTP {}: {}", status, String::from_utf8_lossy(&raw[..raw.len().min(300)]));
        }
        // Non-stream lite map update may legitimately return an empty HTTP 200 body.
        if raw.is_empty() {
            return Ok(MapResponse::default());
        }
        // Non-stream map: one or more framed messages; take last non-keepalive.
        let mut cursor = std::io::Cursor::new(&raw[..]);
        let mut last = None;
        while cursor.position() < raw.len() as u64 {
            let mut szb = [0u8; 4];
            std::io::Read::read_exact(&mut cursor, &mut szb)?;
            let sz = u32::from_le_bytes(szb) as usize;
            let mut buf = vec![0u8; sz];
            std::io::Read::read_exact(&mut cursor, &mut buf)?;
            let json = decode_zstd(&buf).context("zstd decode map response")?;
            let mr: MapResponse = serde_json::from_slice(&json).context("json decode MapResponse")?;
            if !mr.keep_alive {
                last = Some(mr);
            }
        }
        last.ok_or_else(|| anyhow!("map response had no non-keepalive message"))
    }

    /// Open streaming map session. Returns session holder + body stream.
    pub async fn map_stream(&self, node_priv: &[u8; 32], disco_priv: &[u8; 32], endpoints: &[String], hostname: &str, preferred_derp: Option<i64>, backend_log_id: &str) -> Result<MapStream> {
        let node_pub = keys::public_from_private(node_priv);
        let disco_pub = keys::public_from_private(disco_priv);
        let req = MapRequest {
            version: CAPVER,
            compress: "zstd".to_string(),
            keep_alive: true,
            node_key: keys::prefixed_hex("nodekey:", &node_pub),
            disco_key: Some(keys::prefixed_hex("discokey:", &disco_pub)),
            endpoints: endpoints.to_vec(),
            stream: true,
            omit_peers: false,
            hostinfo: Some(build_hostinfo(hostname, preferred_derp, backend_log_id)),
        };
        let body = serde_json::to_vec(&req)?;
        let mut nc = self.open_noise_http2().await?;
        let resp = nc.post(&self.server_host, "/machine/map", body, Some(&req.node_key)).await?;
        if resp.status() != StatusCode::OK {
            let st = resp.status();
            let raw = resp.into_body().collect().await?.to_bytes();
            bail!("stream map HTTP {}: {}", st, String::from_utf8_lossy(&raw[..raw.len().min(300)]));
        }
        Ok(MapStream {
            _nc: nc,
            body: resp.into_body(),
            buf: Vec::new(),
        })
    }
}

pub struct MapStream {
    _nc: NoiseHttp2,
    body: Incoming,
    buf: Vec<u8>,
}

impl MapStream {
    pub async fn next_map(&mut self) -> Result<Option<MapResponse>> {
        loop {
            while self.buf.len() < 4 {
                match self.body.frame().await {
                    Some(Ok(f)) => {
                        if let Some(b) = f.data_ref() {
                            self.buf.extend_from_slice(b);
                        }
                    }
                    Some(Err(e)) => bail!("map stream body error: {}", e),
                    None => return Ok(None),
                }
            }
            let sz = u32::from_le_bytes([self.buf[0], self.buf[1], self.buf[2], self.buf[3]]) as usize;
            if sz > 256 << 20 {
                bail!("map frame size too large: {}", sz);
            }
            while self.buf.len() < 4 + sz {
                match self.body.frame().await {
                    Some(Ok(f)) => {
                        if let Some(b) = f.data_ref() {
                            self.buf.extend_from_slice(b);
                        }
                    }
                    Some(Err(e)) => bail!("map stream body error: {}", e),
                    None => bail!("map stream closed mid-frame"),
                }
            }
            let payload: Vec<u8> = self.buf[4..4 + sz].to_vec();
            self.buf.drain(..4 + sz);
            let json = decode_zstd(&payload).context("zstd decode MapResponse")?;
            let mr: MapResponse = serde_json::from_slice(&json).context("parse MapResponse JSON")?;
            if mr.keep_alive {
                continue;
            }
            return Ok(Some(mr));
        }
    }
}

pub fn build_hostinfo(hostname: &str, preferred_derp: Option<i64>, backend_log_id: &str) -> Hostinfo {
    Hostinfo {
        ipn_version: Some("1.106.7".to_string()),
        backend_log_id: Some(backend_log_id.to_string()),
        frontend_log_id: None,
        os: Some("linux".to_string()),
        os_version: Some("6.6".to_string()),
        distro: Some("arch".to_string()),
        hostname: Some(hostname.to_string()),
        shields_up: Some(true),
        machine: Some(std::env::consts::ARCH.to_string()),
        go_arch: Some(if std::env::consts::ARCH == "aarch64" { "arm64".to_string() } else { std::env::consts::ARCH.to_string() }),
        go_version: Some("go1.24.0".to_string()),
        userspace: Some(true),
        userspace_router: Some(true),
        net_info: preferred_derp.map(|d| NetInfo { preferred_derp: Some(d), link_type: Some("wifi".to_string()) }),
        extra: std::collections::HashMap::new(),
    }
}

trait AsyncStream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> AsyncStream for T {}

struct PrefixedDuplex {
    prefix: Vec<u8>,
    pos: usize,
    inner: tokio::io::DuplexStream,
}

impl AsyncRead for PrefixedDuplex {
    fn poll_read(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>, buf: &mut tokio::io::ReadBuf<'_>) -> std::task::Poll<std::io::Result<()>> {
        if self.pos < self.prefix.len() {
            let n = (self.prefix.len() - self.pos).min(buf.remaining());
            buf.put_slice(&self.prefix[self.pos..self.pos + n]);
            self.pos += n;
            return std::task::Poll::Ready(Ok(()));
        }
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for PrefixedDuplex {
    fn poll_write(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>, data: &[u8]) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, data)
    }
    fn poll_flush(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

async fn read_http_headers<S: AsyncRead + Unpin>(stream: &mut S) -> Result<String> {
    let mut buf = Vec::with_capacity(512);
    let mut byte = [0u8; 1];
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(15);
    while buf.len() < 16384 {
        tokio::time::timeout_at(deadline, stream.read_exact(&mut byte))
            .await
            .context("timeout reading HTTP upgrade response")??;
        buf.push(byte[0]);
        if buf.ends_with(b"\r\n\r\n") {
            return String::from_utf8(buf).context("non-utf8 HTTP headers");
        }
    }
    bail!("HTTP upgrade response headers too large");
}

fn decode_zstd(data: &[u8]) -> Result<Vec<u8>> {
    let mut dec = ruzstd::decoding::StreamingDecoder::new(&data[..])
        .map_err(|e| anyhow!("zstd init failed: {:?}", e))?;
    let mut out = Vec::new();
    std::io::Read::read_to_end(&mut dec, &mut out).map_err(|e| anyhow!("zstd decode failed: {}", e))?;
    Ok(out)
}
