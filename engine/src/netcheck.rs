use crate::derp::node_stun_addr;
use crate::stun;
use crate::tailcfg::DERPMap;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tokio::net::UdpSocket;
use tokio::sync::oneshot;

pub struct StunProber {
    pending: Arc<Mutex<HashMap<[u8; 12], oneshot::Sender<SocketAddr>>>>,
}

impl StunProber {
    pub fn new() -> Self {
        Self { pending: Arc::new(Mutex::new(HashMap::new())) }
    }

    /// Handle a STUN response packet received on our UDP socket. Returns true if consumed.
    pub fn handle_packet(&self, pkt: &[u8]) -> bool {
        if let Some((tx, addr)) = stun::parse_response(pkt) {
            if let Some(tx_send) = self.pending.lock().unwrap().remove(&tx) {
                let _ = tx_send.send(addr);
                return true;
            }
            return true; // Still a STUN packet; consumed.
        }
        false
    }

    /// Send STUN binding requests to targets; returns list of external mapped addresses (unique, ordered by frequency).
    pub async fn discover_endpoints(&self, udp: &Arc<UdpSocket>, targets: &[(String, u16)]) -> Vec<SocketAddr> {
        let mut addrs = Vec::new();
        let dns_futs: Vec<_> = targets.iter().take(12).map(|(h, p)| async move {
            let h = h.clone();
            let p = *p;
            match tokio::time::timeout(std::time::Duration::from_millis(1200), tokio::net::lookup_host((h, p))).await {
                Ok(Ok(mut it)) => it.find(|sa| sa.is_ipv4()),
                _ => None,
            }
        }).collect();
        for sa in futures::future::join_all(dns_futs).await.into_iter().flatten() {
            addrs.push(sa);
        }
        addrs.sort();
        addrs.dedup();

        let mut receivers = Vec::new();
        for sa in &addrs {
            let tx_id = stun::random_tx_id();
            let (tx_s, rx) = oneshot::channel();
            self.pending.lock().unwrap().insert(tx_id, tx_s);
            let req = stun::request(&tx_id);
            let _ = udp.send_to(&req, *sa).await;
            receivers.push((tx_id, *sa, rx));
        }

        let futs: Vec<_> = receivers.into_iter().map(|(tx_id, _, rx)| async move {
            let res = tokio::time::timeout(std::time::Duration::from_millis(1800), rx).await;
            (tx_id, res)
        }).collect();
        let results = futures::future::join_all(futs).await;
        let mut mapped = Vec::new();
        for (tx_id, res) in results {
            if let Ok(Ok(ext)) = res {
                if !ext.ip().is_unspecified() && !ext.ip().is_loopback() {
                    mapped.push(ext);
                }
            } else {
                self.pending.lock().unwrap().remove(&tx_id);
            }
        }
        // Frequency sort so shared external IP:port (most common NAT mapping) comes first.
        let mut counts: Vec<(SocketAddr, usize)> = Vec::new();
        for m in mapped {
            if let Some(c) = counts.iter_mut().find(|(a, _)| *a == m) {
                c.1 += 1;
            } else {
                counts.push((m, 1));
            }
        }
        counts.sort_by(|a, b| b.1.cmp(&a.1));
        let mut out: Vec<SocketAddr> = counts.into_iter().map(|x| x.0).collect();
        for local in local_lan_addrs(udp.local_addr().map(|a| a.port()).unwrap_or(41641)) {
            if !out.contains(&local) {
                out.push(local);
            }
        }
        out
    }

    /// Measure STUN round-trip per DERP region to choose the closest home region.
    pub async fn choose_home_region(&self, udp: &Arc<UdpSocket>, map: &Option<DERPMap>) -> i64 {
        let Some(dm) = map else { return 0; };
        let mut targets = Vec::new();
        for reg in dm.regions.values() {
            if reg.avoid {
                continue;
            }
            if let Some(n) = reg.nodes.first() {
                if let Some((h, p)) = node_stun_addr(n) {
                    targets.push((reg.region_id, h, p));
                }
            }
        }
        let resolved: Vec<(i64, std::net::SocketAddr)> = {
            let futs: Vec<_> = targets.into_iter().map(|(rid, host, port)| async move {
                match tokio::time::timeout(std::time::Duration::from_millis(1200), tokio::net::lookup_host((host, port))).await {
                    Ok(Ok(mut l)) => l.find(|s| s.is_ipv4()).map(|sa| (rid, sa)),
                    _ => None,
                }
            }).collect();
            futures::future::join_all(futs).await.into_iter().flatten().collect()
        };
        let mut handles = Vec::new();
        for (rid, sa) in resolved {
            let tx_id = stun::random_tx_id();
            let (tx_s, rx) = oneshot::channel();
            self.pending.lock().unwrap().insert(tx_id, tx_s);
            let req = stun::request(&tx_id);
            let start = Instant::now();
            if udp.send_to(&req, sa).await.is_ok() {
                let pend = self.pending.clone();
                let h = tokio::spawn(async move {
                    if tokio::time::timeout(std::time::Duration::from_millis(1500), rx).await.is_ok() {
                        Some(start.elapsed())
                    } else {
                        pend.lock().unwrap().remove(&tx_id);
                        None
                    }
                });
                handles.push((rid, h));
            }
        }
        let mut best: Option<(i64, std::time::Duration)> = None;
        for (rid, h) in handles {
            if let Ok(Some(rtt)) = h.await {
                if best.as_ref().map(|(_, d)| rtt < *d).unwrap_or(true) {
                    best = Some((rid, rtt));
                }
            }
        }
        best.map(|x| x.0).unwrap_or_else(|| {
            dm.regions.keys().filter_map(|k| k.parse::<i64>().ok()).min().unwrap_or(0)
        })
    }
}

pub fn local_lan_addrs(port: u16) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    if let Ok(addrs) = if_addrs::get_if_addrs() {
        for a in addrs {
            let ip = a.ip();
            if !ip.is_loopback() {
                if let IpAddr::V4(_) = ip {
                    out.push(SocketAddr::new(ip, port));
                }
            }
        }
    }
    out
}
