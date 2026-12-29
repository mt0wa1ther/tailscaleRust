use crate::keys;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};

/// "TS💬" (0x54 0x53 0xf0 0x9f 0x92 0xac)
pub const MAGIC: &[u8; 6] = b"TS\xF0\x9F\x92\xAC";

pub const TYPE_PING: u8 = 0x01;
pub const TYPE_PONG: u8 = 0x02;
pub const TYPE_CALL_ME_MAYBE: u8 = 0x03;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiscoMessage {
    Ping { tx_id: [u8; 12], node_key: [u8; 32] },
    Pong { tx_id: [u8; 12], src: SocketAddr },
    CallMeMaybe { endpoints: Vec<SocketAddr> },
}

fn append_ip16_port(out: &mut Vec<u8>, sa: SocketAddr) {
    match sa.ip() {
        IpAddr::V4(v4) => out.extend_from_slice(&v4.to_ipv6_mapped().octets()),
        IpAddr::V6(v6) => out.extend_from_slice(&v6.octets()),
    }
    out.extend_from_slice(&sa.port().to_be_bytes());
}

fn read_ip16_port(b: &[u8]) -> SocketAddr {
    let mut a = [0u8; 16];
    a.copy_from_slice(&b[..16]);
    let port = u16::from_be_bytes([b[16], b[17]]);
    let ip: IpAddr = match Ipv6Addr::from(a).to_ipv4_mapped() {
        Some(v4) => IpAddr::V4(v4),
        None => IpAddr::V6(Ipv6Addr::from(a)),
    };
    SocketAddr::new(ip, port)
}

impl DiscoMessage {
    pub fn marshal_inner(&self) -> Vec<u8> {
        match self {
            DiscoMessage::Ping { tx_id, node_key } => {
                let with_key = node_key.iter().any(|&b| b != 0);
                let mut out = vec![TYPE_PING, 0x00];
                out.extend_from_slice(tx_id);
                if with_key {
                    out.extend_from_slice(node_key);
                }
                out
            }
            DiscoMessage::Pong { tx_id, src } => {
                let mut out = vec![TYPE_PONG, 0x00];
                out.extend_from_slice(tx_id);
                append_ip16_port(&mut out, *src);
                out
            }
            DiscoMessage::CallMeMaybe { endpoints } => {
                let mut out = vec![TYPE_CALL_ME_MAYBE, 0x00];
                for ep in endpoints {
                    append_ip16_port(&mut out, *ep);
                }
                out
            }
        }
    }

    pub fn parse_inner(b: &[u8]) -> Option<Self> {
        if b.len() < 2 {
            return None;
        }
        let t = b[0];
        let p = &b[2..];
        match t {
            TYPE_PING => {
                if p.len() < 12 {
                    return None;
                }
                let mut tx_id = [0u8; 12];
                tx_id.copy_from_slice(&p[..12]);
                let mut node_key = [0u8; 32];
                if p.len() >= 12 + 32 {
                    node_key.copy_from_slice(&p[12..44]);
                    if node_key.iter().all(|&x| x == 0) {
                        node_key = [0u8; 32];
                    }
                }
                Some(DiscoMessage::Ping { tx_id, node_key })
            }
            TYPE_PONG => {
                if p.len() < 30 {
                    return None;
                }
                let mut tx_id = [0u8; 12];
                tx_id.copy_from_slice(&p[..12]);
                let src = read_ip16_port(&p[12..30]);
                Some(DiscoMessage::Pong { tx_id, src })
            }
            TYPE_CALL_ME_MAYBE => {
                let mut endpoints = Vec::new();
                let mut i = 0;
                while i + 18 <= p.len() {
                    endpoints.push(read_ip16_port(&p[i..i + 18]));
                    i += 18;
                }
                Some(DiscoMessage::CallMeMaybe { endpoints })
            }
            _ => None,
        }
    }
}

pub fn looks_like_disco(pkt: &[u8]) -> bool {
    pkt.len() >= 38 + 24 + 16 && pkt.starts_with(MAGIC)
}

/// Encrypt and wrap a disco message into the wire wrapper:
/// magic(6) || sender_disco_pub(32) || nonce(24) || MAC(16) || ct
pub fn encode(
    msg: &DiscoMessage,
    our_disco_pub: &[u8; 32],
    our_disco_priv: &[u8; 32],
    peer_disco_pub: &[u8; 32],
) -> Vec<u8> {
    let inner = msg.marshal_inner();
    let sealed = keys::seal_to(our_disco_priv, peer_disco_pub, &inner).expect("seal");
    let mut out = Vec::with_capacity(38 + sealed.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(our_disco_pub);
    out.extend_from_slice(&sealed);
    out
}

/// Decrypt and parse a disco wrapper; returns (sender_disco_pub, message).
pub fn decode(pkt: &[u8], our_disco_priv: &[u8; 32]) -> Option<([u8; 32], DiscoMessage)> {
    if !looks_like_disco(pkt) {
        return None;
    }
    let mut sender = [0u8; 32];
    sender.copy_from_slice(&pkt[6..38]);
    let inner = keys::open_from(our_disco_priv, &sender, &pkt[38..]).ok()?;
    let msg = DiscoMessage::parse_inner(&inner)?;
    Some((sender, msg))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disco_roundtrip() {
        let a_priv = keys::generate_private_key();
        let b_priv = keys::generate_private_key();
        let a_pub = keys::public_from_private(&a_priv);
        let b_pub = keys::public_from_private(&b_priv);

        let ep1: SocketAddr = "1.2.3.4:41641".parse().unwrap();
        let ep2: SocketAddr = "[2001:db8::5]:9999".parse().unwrap();

        for msg in [
            DiscoMessage::Ping { tx_id: [9; 12], node_key: a_pub },
            DiscoMessage::Pong { tx_id: [8; 12], src: ep1 },
            DiscoMessage::Pong { tx_id: [7; 12], src: ep2 },
            DiscoMessage::CallMeMaybe { endpoints: vec![ep1, ep2] },
        ] {
            let pkt = encode(&msg, &a_pub, &a_priv, &b_pub);
            assert!(looks_like_disco(&pkt));
            let (src_disco, got) = decode(&pkt, &b_priv).unwrap();
            assert_eq!(src_disco, a_pub);
            assert_eq!(got, msg);
        }
    }
}
