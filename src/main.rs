//! Native YaJarvis Rust plugin ("kind": "rust", api 1) wrapping our Tailscale engine.
//! stdout is reserved for the binary JSON RPC protocol (jarvis-plugin-sdk::process).
//! All diagnostic logs go to stderr only; stdout is reserved for framed JSON RPC.

use jarvis_plugin_sdk::{json, process, Map, Plugin, Response, Value};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tailscale_rs::session::{connect_session, ConnectedSession, SessionEvent, SessionOpts};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const DEFAULT_SERVER: &str = "https://controlplane.tailscale.com";

#[derive(Clone)]
struct PluginSettings {
    authkey: String,
    server: String,
    hostname: String,
    socks5_port: u16,
    auto_connect: bool,
    exit_node: String,
    login_web_port: u16,
}

impl PluginSettings {
    fn from_map(m: &Map<String, Value>) -> Self {
        let server = m.get("server").and_then(|v| v.as_str()).unwrap_or(DEFAULT_SERVER).trim().to_string();
        let raw_host = m.get("hostname").and_then(|v| v.as_str()).unwrap_or("yajarvis").trim().to_string();
        let cleaned: String = raw_host
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '-' { c } else { '-' })
            .collect();
        let hostname = cleaned.trim_matches('-').to_string();
        let num_u64 = |key: &str, def: u64| -> u64 {
            m.get(key)
                .and_then(|v| v.as_u64().or_else(|| v.as_f64().map(|f| f.max(0.0) as u64)))
                .unwrap_or(def)
        };
        Self {
            authkey: if m.get("use_authkey").and_then(|v| v.as_bool()).unwrap_or(true) {
                m.get("authkey").and_then(|v| v.as_str()).unwrap_or("").trim().to_string()
            } else {
                String::new()
            },
            server: if server.is_empty() { DEFAULT_SERVER.to_string() } else { server },
            hostname: if hostname.is_empty() { "yajarvis".to_string() } else { hostname },
            socks5_port: num_u64("socks5_port", 1080).min(65535) as u16,
            auto_connect: m.get("auto_connect").and_then(|v| v.as_bool()).unwrap_or(false),
            exit_node: m.get("exit_node").and_then(|v| v.as_str()).unwrap_or("").trim().to_string(),
            login_web_port: num_u64("login_web_port", 18080).min(65535) as u16,
        }
    }
}

struct PluginInner {
    settings: RwLock<PluginSettings>,
    cwd: PathBuf,
    connected: RwLock<Option<Arc<ConnectedSession>>>,
    phase: RwLock<String>,
    auth_url: RwLock<String>,
    web_url: RwLock<String>,
    connecting: AtomicBool,
    web_started: AtomicBool,
    task: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl PluginInner {
    fn is_running(&self) -> bool {
        self.connecting.load(Ordering::SeqCst)
    }

    fn is_connected(&self) -> bool {
        self.connected.read().map(|c| c.is_some()).unwrap_or(false)
    }

    fn status_text(&self) -> String {
        let conn = self.connected.read().ok().and_then(|c| c.clone());
        if let Some(sess) = conn {
            let ips: Vec<String> = sess.engine.self_ips().iter().map(|x| x.to_string()).collect();
            let peers = sess.engine.peer_statuses();
            let online = peers.iter().filter(|p| p.online.unwrap_or(false)).count();
            let mut s = format!(
                "Тейлскейл подключён. Наш адрес {}, устройств в сети: всего {}, активны {}.",
                if ips.is_empty() { "-".to_string() } else { ips.join(", ") },
                peers.len(),
                online
            );
            if let Some(exit_target) = sess.engine.get_exit_node() {
                s.push_str(&format!(" Активный Exit node: {}.", exit_target));
            }
            return s;
        }
        let phase = self.phase.read().map(|p| p.clone()).unwrap_or_default();
        let has_url = self.auth_url.read().map(|u| !u.is_empty()).unwrap_or(false);
        let web = self.web_url.read().map(|u| u.clone()).unwrap_or_default();
        if has_url {
            if !web.is_empty() {
                return format!("Ожидается вход в Google. Откройте на телефоне страницу {web} — там одна кнопка входа через Google.");
            }
            return "Ожидается вход в Google. Откройте веб-страницу плагина или нажмите в карточке «Ссылка и адрес страницы входа».".to_string();
        } else if !phase.is_empty() {
            phase
        } else if !web.is_empty() {
            format!("Тейлскейл не подключён. Страница подключения: {web} — либо скажите «подключи тейлскейл».")
        } else {
            "Тейлскейл пока не подключён. Скажите «подключи тейлскейл» или нажмите кнопку «Подключить Tailscale» в карточке плагина.".to_string()
        }
    }

    fn peers_text(&self) -> String {
        let conn = self.connected.read().ok().and_then(|c| c.clone());
        let Some(sess) = conn else {
            return "Список устройств появится после подключения к сети. Скажите «подключи тейлскейл».".to_string();
        };
        let peers = sess.engine.peer_statuses();
        if peers.is_empty() {
            return "Других устройств в вашей сети Tailscale пока не видно.".to_string();
        }
        let mut parts = Vec::new();
        for p in peers.iter().take(12) {
            let ip = p.ip.map(|i| i.to_string()).unwrap_or_else(|| "без адреса".to_string());
            let st = match p.online {
                Some(true) => "в сети",
                Some(false) => "не в сети",
                None => "статус неизвестен",
            };
            let ex = if p.is_exit_node { ", exit node" } else { "" };
            parts.push(format!("{} (адрес {}, {}{})", p.name, ip, st, ex));
        }
        format!("Устройств в сети: {}. {}", peers.len(), parts.join("; "))
    }

    fn set_exit_node(&self, target: &str) -> String {
        let target = target.trim().to_string();
        let opt = if target.is_empty() { None } else { Some(target.clone()) };
        if let Ok(mut s) = self.settings.write() {
            s.exit_node = target.clone();
        }
        let conn = self.connected.read().ok().and_then(|c| c.clone());
        if let Some(sess) = conn {
            sess.engine.set_exit_node(opt);
            if target.is_empty() {
                return "Exit node отключён. Внешний интернет через туннель не идёт, устройства Tailscale доступны напрямую.".to_string();
            }
            if let Some((name, _)) = sess.engine.active_exit_node_peer() {
                format!("Exit node установлен: {}. Внешний трафик через прокси пойдёт через него.", name)
            } else {
                format!("Устройство «{}» пока не найдено среди пиров, разрешающих Exit node. Exit node сохранён и включится, когда такое устройство появится. Проверьте список командой «устройства тейлскейл».", target)
            }
        } else {
            if target.is_empty() {
                "Exit node отключён (настройки обновлены).".to_string()
            } else {
                format!("Exit node «{}» сохранён в настройках и включится после подключения к Tailscale.", target)
            }
        }
    }

    fn start_connect(self: &Arc<Self>) -> bool {
        if self.is_connected() || self.is_running() {
            return false;
        }
        self.connecting.store(true, Ordering::SeqCst);
        if let Ok(mut p) = self.phase.write() {
            *p = "Подключаемся к сети Tailscale...".to_string();
        }

        let inner = self.clone();
        let handle = tokio::spawn(async move {
            let st = inner.settings.read().map(|s| s.clone()).unwrap_or(PluginSettings {
                authkey: String::new(),
                server: DEFAULT_SERVER.to_string(),
                hostname: "yajarvis".to_string(),
                socks5_port: 1080,
                auto_connect: false,
                exit_node: String::new(),
                login_web_port: 18080,
            });
            let inner_cb = inner.clone();
            let opts = SessionOpts {
                server_url: st.server,
                authkey: if st.authkey.is_empty() { None } else { Some(st.authkey) },
                hostname: st.hostname,
                state_path: inner.cwd.join("tailscale-state.json"),
                socks5_port: if st.socks5_port > 0 { Some(st.socks5_port) } else { None },
                exit_node: if st.exit_node.is_empty() { None } else { Some(st.exit_node) },
                on_event: Some(Arc::new(move |ev| match ev {
                    SessionEvent::AuthUrl(url) => {
                        if let Ok(mut u) = inner_cb.auth_url.write() {
                            *u = url;
                        }
                        if let Ok(mut p) = inner_cb.phase.write() {
                            *p = "Ожидание входа в Google по ссылке".to_string();
                        }
                    }
                    SessionEvent::Log(msg) => {
                        eprintln!("[tailscale-rs] {}", msg);
                        if msg.contains("Вход подтверждён") {
                            if let Ok(mut p) = inner_cb.phase.write() {
                                *p = "Вход подтверждён, загружаем карту сети и поднимаем туннель...".to_string();
                            }
                        }
                    }
                    SessionEvent::Connected => {}
                })),
            };
            match connect_session(&opts, true).await {
                Ok(sess) => {
                    let ips: Vec<String> = sess.engine.self_ips().iter().map(|x| x.to_string()).collect();
                    let msg = format!("Подключено! IP в Tailscale: {}", ips.join(", "));
                    eprintln!("[tailscale-rs] {}", msg);
                    if let Ok(mut u) = inner.auth_url.write() {
                        u.clear();
                    }
                    if let Ok(mut p) = inner.phase.write() {
                        *p = msg;
                    }
                    if let Ok(mut c) = inner.connected.write() {
                        *c = Some(Arc::new(sess));
                    }
                }
                Err(e) => {
                    let msg = format!("Ошибка подключения Tailscale: {e}");
                    eprintln!("[tailscale-rs] {}", msg);
                    if let Ok(mut p) = inner.phase.write() {
                        *p = msg.chars().take(240).collect();
                    }
                }
            }
            inner.connecting.store(false, Ordering::SeqCst);
        });
        *self.task.lock().unwrap() = Some(handle);
        true
    }

    fn start_login_web(self: &Arc<Self>) {
        if self.web_started.load(Ordering::SeqCst) {
            return;
        }
        let port = self.settings.read().map(|s| s.login_web_port).unwrap_or(18080);
        if port == 0 {
            return;
        }
        self.web_started.store(true, Ordering::SeqCst);
        let inner = self.clone();
        tokio::spawn(async move {
            match run_web_server(inner, port).await {
                Ok(()) => {}
                Err(e) => eprintln!("[tailscale-plugin] login web server error: {e}"),
            }
        });
    }
}

fn local_lan_ip() -> String {
    let mut best: Option<std::net::Ipv4Addr> = None;
    if let Ok(list) = if_addrs::get_if_addrs() {
        for a in list {
            if let std::net::IpAddr::V4(v4) = a.ip() {
                if v4.is_loopback() { continue; }
                if v4.is_private() { return v4.to_string(); }
                if best.is_none() { best = Some(v4); }
            }
        }
    }
    if let Some(ip) = best {
        if ip.is_private() { return ip.to_string(); }
    }
    if let Ok(s) = std::net::UdpSocket::bind("0.0.0.0:0") {
        if s.connect("192.168.1.1:80").is_ok() {
            if let Ok(a) = s.local_addr() {
                if let std::net::IpAddr::V4(v4) = a.ip() {
                    if !v4.is_loopback() { return v4.to_string(); }
                }
            }
        }
    }
    best.map(|ip| ip.to_string()).unwrap_or_else(|| "IP-адрес_колонки".to_string())
}

fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            _ => out.push(c),
        }
    }
    out
}

fn url_decode(s: &str) -> String {
    let mut out = Vec::with_capacity(s.len());
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(h) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(h);
                i += 3;
                continue;
            }
        } else if b[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

async fn run_web_server(inner: Arc<PluginInner>, port: u16) -> std::io::Result<()> {
    let listener = match TcpListener::bind(("0.0.0.0", port)).await { Ok(l) => l, Err(_) => TcpListener::bind(("0.0.0.0", 0)).await? };
    let bound_port = listener.local_addr()?.port();
    let url = format!("http://{}:{}", local_lan_ip(), bound_port);
    if let Ok(mut u) = inner.web_url.write() {
        *u = url.clone();
    }
    eprintln!("[tailscale-plugin] login/exit web page listening at {url}");
    loop {
        let (stream, _) = listener.accept().await?;
        let inner_c = inner.clone();
        tokio::spawn(async move {
            let _ = handle_web_client(inner_c, stream).await;
        });
    }
}

fn url_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_' || *b == b'.' {
            out.push(*b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

async fn handle_web_client(inner: Arc<PluginInner>, mut stream: TcpStream) -> std::io::Result<()> {
    let mut buf = Vec::with_capacity(1024);
    let mut b = [0u8; 1];
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        match tokio::time::timeout_at(deadline, stream.read_exact(&mut b)).await {
            Ok(Ok(_)) => {
                buf.push(b[0]);
                if buf.ends_with(b"\r\n\r\n") || buf.len() > 16384 {
                    break;
                }
            }
            _ => return Ok(()),
        }
    }
    let text = String::from_utf8_lossy(&buf);
    let first_line = text.lines().next().unwrap_or("");
    let target = first_line.split_whitespace().nth(1).unwrap_or("/");
    let query = target.split_once('?').map(|x| x.1).unwrap_or("");
    let mut params = Vec::<(String, String)>::new();
    for pair in query.split('&') {
        if pair.is_empty() { continue; }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        params.push((url_decode(k), url_decode(v)));
    }

    let mut redirect = false;
    if let Some((_, act)) = params.iter().find(|(k, _)| k == "action") {
        if act == "connect" {
            inner.start_connect();
            redirect = true;
        }
    }
    if let Some((_, ex)) = params.iter().find(|(k, _)| k == "exit") {
        let msg = inner.set_exit_node(ex);
        eprintln!("[tailscale-plugin] web exit_node set: {}", msg);
        redirect = true;
    }

    if redirect {
        let hdr = b"HTTP/1.1 302 Found\r\nLocation: /\r\nContent-Length: 0\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n";
        stream.write_all(hdr).await?;
        let _ = stream.shutdown().await;
        return Ok(());
    }

    let connected = inner.is_connected();
    let running = inner.is_running();
    let auth_url = inner.auth_url.read().map(|u| u.clone()).unwrap_or_default();
    let status = html_escape(&inner.status_text());
    let refresh = if !connected && (running || !auth_url.is_empty()) { "<meta http-equiv=\"refresh\" content=\"5\">" } else { "" };

    let mut body = String::new();
    body.push_str("<!doctype html><html lang=\"ru\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">");
    body.push_str(refresh);
    body.push_str("<title>Tailscale — YaJarvis</title><style>body{margin:0;background:#141417;color:#f2f2f4;font-family:system-ui,-apple-system,sans-serif;padding:16px;line-height:1.5}.card{max-width:560px;margin:0 auto;background:#202026;border-radius:16px;padding:20px}h1{font-size:22px;margin:0 0 12px}.status{margin:10px 0 18px;color:#d6d6de}.btn{display:inline-block;background:#3a3a46;color:#fff;text-decoration:none;border-radius:10px;padding:14px 18px;font-size:17px;font-weight:600;margin:6px 6px 6px 0;border:0}.google{background:#1e8e3e;font-size:20px;padding:16px 24px;width:100%;box-sizing:border-box;text-align:center}.primary{background:#4f7cff}.tiny{padding:8px 12px;font-size:14px}.muted{color:#a5a5b5;font-size:14px}.row{display:flex;justify-content:space-between;align-items:center;gap:10px;border-bottom:1px solid #30303c;padding:10px 0;flex-wrap:wrap}.mono{word-break:break-all;font-family:monospace;font-size:12px}.active{color:#7ee2a8;font-weight:600}</style></head><body><div class=\"card\"><h1>Tailscale на YaJarvis</h1>");
    body.push_str(&format!("<div class=\"status\">{status}</div>"));

    if connected {
        let sess = inner.connected.read().ok().and_then(|c| c.clone());
        let current_exit = sess.as_ref().and_then(|s| s.engine.get_exit_node()).unwrap_or_default();
        body.push_str("<h2>Exit node (выходной узел для интернета)</h2>");
        if current_exit.is_empty() {
            body.push_str("<p class=\"muted\">Сейчас интернет напрямую не маршрутизируется через Exit node. Нажмите кнопку рядом с нужным устройством, чтобы пропускать трафик через него.</p>");
        } else {
            body.push_str(&format!("<p class=\"active\">Сейчас выбран Exit node: {}</p>", html_escape(&current_exit)));
            body.push_str("<a class=\"btn small\" href=\"/?exit=\">Отключить Exit node</a>");
        }
        if let Some(sess) = sess {
            let peers = sess.engine.peer_statuses();
            if peers.is_empty() {
                body.push_str("<p class=\"muted\">Других устройств в сети пока нет.</p>");
            }
            let mut exit_peers = 0usize;
            for p in peers.iter().filter(|p| p.is_exit_node) {
                exit_peers += 1;
                let ip = p.ip.map(|x| x.to_string()).unwrap_or_default();
                let online = match p.online { Some(true) => "в сети", Some(false) => "не в сети", None => "—" };
                body.push_str(&format!(
                    "<div class=\"row\"><div><b>{}</b><br><span class=\"muted\">{} · {}</span></div><a class=\"btn tiny\" href=\"/?exit={}\">Как Exit node</a></div>",
                    html_escape(&p.name),
                    html_escape(&ip),
                    online,
                    url_encode(&p.name)
                ));
            }
            if exit_peers == 0 {
                body.push_str("<p class=\"muted\">Устройства, разрешающие Exit node, пока не найдены. Включите Exit node для нужного сервера в админ-панели Tailscale и обновите страницу.</p>");
            }
        }
    } else if !auth_url.is_empty() {
        body.push_str(&format!(
            "<a class=\"btn google\" href=\"{}\" target=\"_blank\" rel=\"noopener\">Войти через Google-аккаунт</a><p class=\"muted\">Кнопка откроет страницу входа Tailscale / Google. После подтверждения устройства вернитесь на эту вкладку — она обновляется сама каждые 5 секунд.</p><p class=\"mono muted\">{}</p>",
            html_escape(&auth_url),
            html_escape(&auth_url)
        ));
    } else {
        body.push_str("<a class=\"btn primary\" href=\"/?action=connect\">Подключить Tailscale</a>");
        if !running {
            body.push_str("<p class=\"muted\">Или вставьте Auth key в настройках плагина в панели YaJarvis — тогда вход без браузера. Для входа в аккаунт Google нажмите «Подключить Tailscale» и через несколько секунд кнопка входа появится на этой странице.</p>");
        }
    }
    body.push_str("</div></body></html>");

    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    stream.write_all(resp.as_bytes()).await?;
    let _ = stream.shutdown().await;
    Ok(())
}

struct TailscalePlugin {
    inner: Arc<PluginInner>,
}

impl TailscalePlugin {
    fn handle_voice(&self, tail: &str) -> Response<'_> {
        let inner = self.inner.clone();
        let t = tail.trim().to_lowercase().replace('ё', "е");
        Box::pin(async move {
            let ans = match t.as_str() {
                "" | "статус" | "статус сети" | "как сеть" | "как дела" => inner.status_text(),
                "подключи" | "подключись" | "включи" | "подключи сеть" | "подключись к сети" => {
                    if inner.is_connected() {
                        inner.status_text()
                    } else {
                        inner.start_connect();
                        "Подключаю Тейлскейл в фоне. Для входа через Google откройте страницу входа из статуса.".to_string()
                    }
                }
                "устройства" | "список устройств" | "пиры" | "покажи устройства" => inner.peers_text(),
                "отключи exit node" | "выключи exit node" | "без exit node" | "выход напрямую" => inner.set_exit_node(""),
                _ => {
                    let ex_target = t
                        .strip_prefix("exit node ")
                        .or_else(|| t.strip_prefix("экзит нод "))
                        .or_else(|| t.strip_prefix("через exit node "));
                    if let Some(ex) = ex_target {
                        inner.set_exit_node(ex.trim())
                    } else {
                        let target = t
                            .strip_prefix("проверь связь с ")
                            .or_else(|| t.strip_prefix("пинг "))
                            .or_else(|| t.strip_prefix("проверь "))
                            .or_else(|| t.strip_prefix("узел "));
                        if let Some(target) = target {
                            let target = target.trim().to_string();
                            if target.is_empty() {
                                "Укажите имя устройства для проверки связи.".to_string()
                            } else if let Some(sess) = inner.connected.read().ok().and_then(|c| c.clone()) {
                                match tokio::time::timeout(Duration::from_secs(12), sess.engine.ping_report(&target, 2)).await {
                                    Ok(Ok((got, lines))) => {
                                        if got > 0 {
                                            let detail = lines.iter().find(|l| l.contains("мс")).cloned().unwrap_or_default();
                                            format!("Устройство {} отвечает через Тейлскейл. {} (ответов {} из 2)", target, detail, got)
                                        } else {
                                            format!("Устройство {} пока не отвечает. Проверьте, что оно включено и подключено к вашей сети.", target)
                                        }
                                    }
                                    Ok(Err(e)) => format!("Не удалось проверить устройство: {e}"),
                                    Err(_) => "Проверка связи заняла слишком много времени. Попробуйте ещё раз чуть позже.".to_string(),
                                }
                            } else {
                                inner.start_connect();
                                "Сначала подключаю сеть. Повторите проверку через несколько секунд.".to_string()
                            }
                        } else {
                            inner.status_text()
                        }
                    }
                }
            };
            Ok(json!({ "status": "handled", "answer": ans }))
        })
    }
}

impl Plugin for TailscalePlugin {
    fn tools(&self) -> Vec<Value> {
        vec![
            json!({
                "type": "function",
                "name": "tailscale_status",
                "description": "Узнать статус подключения колонки к сети Tailscale и адрес устройства.",
                "parameters": { "type": "object", "properties": {} }
            }),
            json!({
                "type": "function",
                "name": "tailscale_connect",
                "description": "Подключить колонку к сети Tailscale пользователя и вернуть адрес в сети.",
                "parameters": { "type": "object", "properties": {} }
            }),
            json!({
                "type": "function",
                "name": "tailscale_peers",
                "description": "Показать список устройств в сети Tailscale пользователя с их адресами, статусом и пометкой Exit node.",
                "parameters": { "type": "object", "properties": {} }
            }),
            json!({
                "type": "function",
                "name": "tailscale_ping",
                "description": "Проверить связь с устройством в сети Tailscale (пинг по имени или Tailscale IP).",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "target": { "type": "string", "description": "Имя устройства в Tailscale или его IP-адрес 100.x.x.x" }
                    },
                    "required": ["target"]
                }
            }),
            json!({
                "type": "function",
                "name": "tailscale_exit_node",
                "description": "Включить, сменить или отключить Exit node (выходной узел интернета) для трафика через Tailscale SOCKS5-прокси.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "node": { "type": "string", "description": "Имя устройства в Tailscale или его IP для использования как Exit node. Пустая строка — отключить Exit node." }
                    }
                }
            }),
        ]
    }

    fn configure(&self, settings: Map<String, Value>) {
        let s = PluginSettings::from_map(&settings);
        let exit = s.exit_node.clone();
        if let Ok(mut guard) = self.inner.settings.write() {
            *guard = s;
        }
        if let Some(sess) = self.inner.connected.read().ok().and_then(|c| c.clone()) {
            sess.engine.set_exit_node(if exit.is_empty() { None } else { Some(exit) });
        }
        if settings.get("auto_connect").and_then(|v| v.as_bool()).unwrap_or(false) {
            self.inner.start_connect();
        }
    }

    fn request(&self, method: &str, params: Value) -> Response<'_> {
        let method = method.to_owned();
        let inner = self.inner.clone();
        Box::pin(async move {
            match method.as_str() {
                "command" => {
                    let text = params.as_str().unwrap_or("");
                    match text {
                        "подключи тейлскейл" | "подключи tailscale" | "включи тейлскейл" | "включи tailscale" | "подключи тейлскейл сеть" => {
                            inner.start_connect();
                            let web = inner.web_url.read().map(|u| u.clone()).unwrap_or_default();
                            if web.is_empty() {
                                Ok(json!("Подключаю Тейлскейл в фоне. Скажите статус тейлскейл через несколько секунд."))
                            } else {
                                Ok(json!(format!("Подключаю Тейлскейл в фоне. Для входа откройте страницу {web}.")))
                            }
                        }
                        "статус тейлскейл" | "тейлскейл статус" | "статус tailscale" | "tailscale статус" => {
                            Ok(json!(inner.status_text()))
                        }
                        "устройства тейлскейл" | "устройства tailscale" | "список устройств tailscale" => {
                            Ok(json!(inner.peers_text()))
                        }
                        _ => Ok(Value::Null),
                    }
                }
                "voice.command" => {
                    let text = params.get("text").and_then(|v| v.as_str()).unwrap_or("");
                    let p = TailscalePlugin { inner };
                    p.handle_voice(text).await
                }
                "tool" => {
                    let name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
                    match name {
                        "tailscale_status" => Ok(json!(inner.status_text())),
                        "tailscale_peers" => Ok(json!(inner.peers_text())),
                        "tailscale_exit_node" => {
                            let node = params["arguments"]["node"].as_str().unwrap_or("");
                            Ok(json!(inner.set_exit_node(node)))
                        }
                        "tailscale_connect" => {
                            if inner.is_connected() {
                                return Ok(json!(inner.status_text()));
                            }
                            let started = inner.start_connect();
                            if !started {
                                return Ok(json!(inner.status_text()));
                            }
                            let h = inner.task.lock().unwrap().take();
                            if let Some(h) = h {
                                let _ = tokio::time::timeout(Duration::from_secs(11), h).await;
                            }
                            Ok(json!(inner.status_text()))
                        }
                        "tailscale_ping" => {
                            let target = params["arguments"]["target"].as_str().unwrap_or("").trim().to_string();
                            if target.is_empty() {
                                return Err("Укажите target — имя устройства или его Tailscale IP".to_string());
                            }
                            let sess = inner.connected.read().ok().and_then(|c| c.clone());
                            match sess {
                                Some(sess) => {
                                    match tokio::time::timeout(Duration::from_secs(12), sess.engine.ping_report(&target, 2)).await {
                                        Ok(Ok((got, lines))) => Ok(json!(format!(
                                            "Ответов от {}: {}/2. {}",
                                            target,
                                            got,
                                            lines.join(". ")
                                        ))),
                                        Ok(Err(e)) => Err(e.to_string()),
                                        Err(_) => Ok(json!("Проверка связи заняла слишком много времени. Попробуйте позже.")),
                                    }
                                }
                                None => {
                                    inner.start_connect();
                                    Ok(json!("Сеть Tailscale ещё не подключена — запустил подключение в фоне. Повторите проверку связи через несколько секунд."))
                                }
                            }
                        }
                        _ => Err(format!("Неизвестный инструмент: {name}")),
                    }
                }
                "panel.action" => {
                    let action = params.get("action").and_then(|v| v.as_str()).unwrap_or("");
                    match action {
                        "connect" => {
                            inner.start_connect();
                            Ok(json!({ "message": inner.status_text().chars().take(480).collect::<String>() }))
                        }
                        "status" => Ok(json!({ "message": inner.status_text().chars().take(480).collect::<String>() })),
                        "login-url" => {
                            let url = inner.auth_url.read().map(|u| u.clone()).unwrap_or_default();
                            let web = inner.web_url.read().map(|u| u.clone()).unwrap_or_default();
                            let msg = if !url.is_empty() && !web.is_empty() {
                                format!("Проще всего открыть на телефоне страницу входа: {web} (там кнопка входа Google). Прямая ссылка: {url}")
                            } else if !url.is_empty() {
                                format!("Откройте в браузере и войдите через Google: {url}")
                            } else {
                                inner.status_text()
                            };
                            Ok(json!({ "message": msg.chars().take(480).collect::<String>() }))
                        }
                        _ => Ok(json!({ "message": inner.status_text().chars().take(480).collect::<String>() })),
                    }
                }
                _ => Ok(Value::Null),
            }
        })
    }

    fn stop(&self) {
        eprintln!("[tailscale-plugin] stop requested");
    }
}

#[cfg(test)]
mod tests {
    use super::PluginSettings;
    use serde_json::{json, Map, Value};

    #[test]
    fn use_authkey_switch_keeps_saved_key_but_ignores_it_for_login() {
        let mut map = Map::new();
        map.insert("authkey".to_string(), Value::String("test-key".to_string()));
        assert_eq!(PluginSettings::from_map(&map).authkey, "test-key");
        map.insert("use_authkey".to_string(), json!(false));
        let disabled = PluginSettings::from_map(&map);
        assert!(disabled.authkey.is_empty());
        map.insert("use_authkey".to_string(), json!(true));
        assert_eq!(PluginSettings::from_map(&map).authkey, "test-key");
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> std::io::Result<()> {
    #[allow(deprecated)]
    {
        let _ = rustls::crypto::ring::default_provider().install_default();
    }
    process::serve(|init| {
        let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        let settings = PluginSettings::from_map(&init.settings);
        let auto = settings.auto_connect;
        let inner = Arc::new(PluginInner {
            settings: RwLock::new(settings),
            cwd,
            connected: RwLock::new(None),
            phase: RwLock::new(String::new()),
            auth_url: RwLock::new(String::new()),
            web_url: RwLock::new(String::new()),
            connecting: AtomicBool::new(false),
            web_started: AtomicBool::new(false),
            task: Mutex::new(None),
        });
        inner.start_login_web();
        if auto {
            inner.start_connect();
        }
        eprintln!("[tailscale-plugin] initialized, pid={}", std::process::id());
        Ok(Box::new(TailscalePlugin { inner }))
    })
    .await
}
