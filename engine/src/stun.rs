use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

const ATTR_SOFTWARE: u16 = 0x8022;
const ATTR_FINGERPRINT: u16 = 0x8028;
const ATTR_MAPPED_ADDRESS: u16 = 0x0001;
const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;
const ATTR_XOR_MAPPED_ADDRESS_ALT: u16 = 0x8020;
const SOFTWARE: &[u8] = b"tailnode";
const MAGIC_COOKIE: [u8; 4] = [0x21, 0x12, 0xa4, 0x42];

pub fn random_tx_id() -> [u8; 12] {
    let mut tx = [0u8; 12];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut tx);
    tx
}

fn append_u16(v: &mut Vec<u8>, n: u16) {
    v.extend_from_slice(&n.to_be_bytes());
}

fn append_u32(v: &mut Vec<u8>, n: u32) {
    v.extend_from_slice(&n.to_be_bytes());
}

pub fn is_stun(b: &[u8]) -> bool {
    b.len() >= 20 && (b[0] & 0xc0) == 0 && b[4..8] == MAGIC_COOKIE
}

/// Tailscale-compatible STUN binding request (software "tailnode" + fingerprint).
pub fn request(tx_id: &[u8; 12]) -> Vec<u8> {
    let attr_len = 4 + SOFTWARE.len() + 8;
    let mut b = Vec::with_capacity(20 + attr_len);
    b.push(0x00);
    b.push(0x01);
    append_u16(&mut b, attr_len as u16);
    b.extend_from_slice(&MAGIC_COOKIE);
    b.extend_from_slice(tx_id);

    append_u16(&mut b, ATTR_SOFTWARE);
    append_u16(&mut b, SOFTWARE.len() as u16);
    b.extend_from_slice(SOFTWARE);

    let fp = crc32fast::hash(&b) ^ 0x5354554e;
    append_u16(&mut b, ATTR_FINGERPRINT);
    append_u16(&mut b, 4);
    append_u32(&mut b, fp);
    b
}

/// Parse a STUN binding request; returns transaction ID.
pub fn parse_binding_request(b: &[u8]) -> Option<[u8; 12]> {
    if !is_stun(b) || b[0] != 0x00 || b[1] != 0x01 {
        return None;
    }
    let msg_len = u16::from_be_bytes([b[2], b[3]]) as usize;
    if b.len() < 20 + msg_len {
        return None;
    }
    let mut tx = [0u8; 12];
    tx.copy_from_slice(&b[8..20]);
    Some(tx)
}

pub fn response(tx_id: &[u8; 12], addr: SocketAddr) -> Vec<u8> {
    let ip_len = match addr.ip() {
        IpAddr::V4(_) => 4,
        IpAddr::V6(_) => 16,
    };
    let attrs_len = 8 + ip_len;
    let mut b = Vec::with_capacity(20 + attrs_len);
    b.extend_from_slice(&[0x01, 0x01]);
    append_u16(&mut b, attrs_len as u16);
    b.extend_from_slice(&MAGIC_COOKIE);
    b.extend_from_slice(tx_id);
    append_u16(&mut b, ATTR_XOR_MAPPED_ADDRESS);
    append_u16(&mut b, (4 + ip_len) as u16);
    b.push(0);
    b.push(if ip_len == 4 { 1 } else { 2 });
    append_u16(&mut b, addr.port() ^ 0x2112);
    let full_ip: [u8; 16] = match addr.ip() {
        IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
        IpAddr::V6(v6) => v6.octets(),
    };
    for i in 0..(if matches!(addr.ip(), IpAddr::V4(_)) { 4 } else { 16 }) {
        let byte = full_ip[if matches!(addr.ip(), IpAddr::V4(_)) { 12 + i } else { i }];
        let xor_byte = if i < 4 { MAGIC_COOKIE[i] } else { tx_id[i - 4] };
        b.push(byte ^ xor_byte);
    }
    b
}

pub fn parse_response(b: &[u8]) -> Option<([u8; 12], SocketAddr)> {
    if !is_stun(b) || b[0] != 0x01 || b[1] != 0x01 {
        return None;
    }
    let msg_len = u16::from_be_bytes([b[2], b[3]]) as usize;
    if b.len() < 20 + msg_len {
        return None;
    }
    let mut tx = [0u8; 12];
    tx.copy_from_slice(&b[8..20]);
    let mut mapped: Option<SocketAddr> = None;
    let mut pos = 20;
    while pos + 4 <= 20 + msg_len {
        let at = u16::from_be_bytes([b[pos], b[pos + 1]]);
        let al = u16::from_be_bytes([b[pos + 2], b[pos + 3]]) as usize;
        pos += 4;
        if pos + al > b.len() {
            return None;
        }
        let a = &b[pos..pos + al];
        if at == ATTR_XOR_MAPPED_ADDRESS || at == ATTR_XOR_MAPPED_ADDRESS_ALT || at == ATTR_MAPPED_ADDRESS {
            if a.len() >= 8 {
                let fam = a[1];
                let is_xor = at != ATTR_MAPPED_ADDRESS;
                let port = u16::from_be_bytes([a[2], a[3]]) ^ if is_xor { 0x2112 } else { 0 };
                if fam == 1 && a.len() >= 8 {
                    let mut ip = [0u8; 4];
                    for i in 0..4 {
                        ip[i] = a[4 + i] ^ if is_xor { MAGIC_COOKIE[i] } else { 0 };
                    }
                    mapped = Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip)), port));
                } else if fam == 2 && a.len() >= 20 {
                    let mut ip = [0u8; 16];
                    for i in 0..16 {
                        let x = if i < 4 { MAGIC_COOKIE[i] } else { tx[i - 4] };
                        ip[i] = a[4 + i] ^ if is_xor { x } else { 0 };
                    }
                    mapped = Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(ip)), port));
                }
            }
        }
        pos += (al + 3) & !3;
    }
    mapped.map(|m| (tx, m))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stun_roundtrip() {
        let tx = random_tx_id();
        let req = request(&tx);
        assert!(is_stun(&req));
        assert_eq!(parse_binding_request(&req).unwrap(), tx);
        let addr: SocketAddr = "203.0.113.45:41641".parse().unwrap();
        let resp = response(&tx, addr);
        let (rtx, raddr) = parse_response(&resp).unwrap();
        assert_eq!(rtx, tx);
        assert_eq!(raddr, addr);

        let addr6: SocketAddr = "[2001:db8::1]:12345".parse().unwrap();
        let resp6 = response(&tx, addr6);
        assert_eq!(parse_response(&resp6).unwrap().1, addr6);
    }
}
