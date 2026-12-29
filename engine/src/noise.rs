use anyhow::{bail, Context, Result};
use blake2::{Blake2s256, Digest};
use boringtun::x25519::{PublicKey, StaticSecret};
use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce, Tag};
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream};

const PROTOCOL_NAME: &[u8] = b"Noise_IK_25519_ChaChaPoly_BLAKE2s";
const PROLOGUE_PREFIX: &[u8] = b"Tailscale Control Protocol v";
const MSG_INITIATION: u8 = 1;
const MSG_RESPONSE: u8 = 2;
const MSG_ERROR: u8 = 3;
const MSG_RECORD: u8 = 4;

const MAX_MESSAGE_SIZE: usize = 4096;
const MAX_CIPHERTEXT_SIZE: usize = MAX_MESSAGE_SIZE - 3;
const MAX_PLAINTEXT_SIZE: usize = MAX_CIPHERTEXT_SIZE - 16;

fn blake2s256(data: &[u8]) -> [u8; 32] {
    let mut h = Blake2s256::new();
    h.update(data);
    let out = h.finalize();
    let mut r = [0u8; 32];
    r.copy_from_slice(&out);
    r
}

fn hmac_blake2s(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    // RFC 2104 HMAC with BLAKE2s-256 (64-byte block size).
    let mut k = [0u8; 64];
    if key.len() > 64 {
        k[..32].copy_from_slice(&blake2s256(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0u8; 64];
    let mut opad = [0u8; 64];
    for i in 0..64 {
        ipad[i] = k[i] ^ 0x36;
        opad[i] = k[i] ^ 0x5c;
    }
    let mut inner = Blake2s256::new();
    inner.update(&ipad);
    for p in parts {
        inner.update(p);
    }
    let inner_hash = inner.finalize();
    let mut outer = Blake2s256::new();
    outer.update(&opad);
    outer.update(&inner_hash);
    let out = outer.finalize();
    let mut r = [0u8; 32];
    r.copy_from_slice(&out);
    r
}

/// HKDF-Extract + Expand with BLAKE2s-256 (Go's hkdf.New(blake2s256, secret, salt, info=nil)).
fn hkdf_blake2s(secret: &[u8], salt: &[u8], out_len: usize) -> Vec<u8> {
    let prk = if salt.is_empty() {
        hmac_blake2s(&[0u8; 32], &[secret])
    } else {
        hmac_blake2s(salt, &[secret])
    };
    let mut out = Vec::with_capacity(out_len);
    let mut prev: Vec<u8> = Vec::new();
    let mut counter: u8 = 1;
    while out.len() < out_len {
        prev = hmac_blake2s(&prk, &[&prev, &[counter]]).to_vec();
        out.extend_from_slice(&prev);
        counter = counter.wrapping_add(1);
    }
    out.truncate(out_len);
    out
}

fn x25519(priv_bytes: &[u8; 32], pub_bytes: &[u8; 32]) -> Result<[u8; 32]> {
    let sk = StaticSecret::from(*priv_bytes);
    let pk = PublicKey::from(*pub_bytes);
    let shared = sk.diffie_hellman(&pk).to_bytes();
    if shared.iter().all(|&b| b == 0) {
        bail!("X25519 produced all-zero shared secret (low-order point)");
    }
    Ok(shared)
}

fn chp(key: &[u8; 32]) -> ChaCha20Poly1305 {
    ChaCha20Poly1305::new(Key::from_slice(key))
}

fn record_nonce(counter: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[4..12].copy_from_slice(&counter.to_be_bytes());
    n
}

struct SymmetricState {
    h: [u8; 32],
    ck: [u8; 32],
}

impl SymmetricState {
    fn new() -> Self {
        let h = blake2s256(PROTOCOL_NAME);
        Self { h, ck: h }
    }

    fn mix_hash(&mut self, data: &[u8]) {
        let mut input = Vec::with_capacity(32 + data.len());
        input.extend_from_slice(&self.h);
        input.extend_from_slice(data);
        self.h = blake2s256(&input);
    }

    fn mix_dh(&mut self, priv_bytes: &[u8; 32], pub_bytes: &[u8; 32]) -> Result<[u8; 32]> {
        let dh = x25519(priv_bytes, pub_bytes)?;
        let out = hkdf_blake2s(&dh, &self.ck, 64);
        self.ck.copy_from_slice(&out[..32]);
        let mut k = [0u8; 32];
        k.copy_from_slice(&out[32..64]);
        Ok(k)
    }

    fn encrypt_and_hash(&mut self, k: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>> {
        let c = chp(k);
        let mut buf = plaintext.to_vec();
        let tag = c
            .encrypt_in_place_detached(Nonce::from_slice(&[0u8; 12]), &self.h, &mut buf)
            .map_err(|_| anyhow::anyhow!("handshake encryption failed"))?;
        let mut ct = buf;
        ct.extend_from_slice(&tag);
        self.mix_hash(&ct);
        Ok(ct)
    }

    fn decrypt_and_hash(&mut self, k: &[u8; 32], ciphertext: &[u8]) -> Result<Vec<u8>> {
        if ciphertext.len() < 16 {
            bail!("short handshake ciphertext");
        }
        let c = chp(k);
        let mut buf = ciphertext[..ciphertext.len() - 16].to_vec();
        let tag = Tag::from_slice(&ciphertext[ciphertext.len() - 16..]);
        c.decrypt_in_place_detached(Nonce::from_slice(&[0u8; 12]), &self.h, &mut buf, tag)
            .map_err(|_| anyhow::anyhow!("handshake authentication failed"))?;
        self.mix_hash(ciphertext);
        Ok(buf)
    }

    fn split(&self) -> ([u8; 32], [u8; 32]) {
        let out = hkdf_blake2s(&[], &self.ck, 64);
        let mut k1 = [0u8; 32];
        let mut k2 = [0u8; 32];
        k1.copy_from_slice(&out[..32]);
        k2.copy_from_slice(&out[32..64]);
        (k1, k2)
    }
}

pub struct InitiatorHandshake {
    s: SymmetricState,
    e_priv: [u8; 32],
    machine_priv: [u8; 32],
}

impl InitiatorHandshake {
    /// Build the 101-byte initiation message (Tailscale controlbase.ClientDeferred).
    pub fn new(machine_priv: &[u8; 32], control_pub: &[u8; 32], protocol_version: u16) -> Result<(Self, [u8; 101])> {
        let mut s = SymmetricState::new();
        let mut prologue = PROLOGUE_PREFIX.to_vec();
        prologue.extend_from_slice(protocol_version.to_string().as_bytes());
        s.mix_hash(&prologue);
        s.mix_hash(control_pub);

        let e_priv = crate::keys::generate_private_key();
        let e_pub = crate::keys::public_from_private(&e_priv);
        let machine_pub = crate::keys::public_from_private(machine_priv);

        let mut init = [0u8; 101];
        init[0..2].copy_from_slice(&protocol_version.to_be_bytes());
        init[2] = MSG_INITIATION;
        init[3..5].copy_from_slice(&96u16.to_be_bytes());
        init[5..37].copy_from_slice(&e_pub);
        s.mix_hash(&e_pub);

        let es_k = s.mix_dh(&e_priv, control_pub)?;
        let enc_machine_pub = s.encrypt_and_hash(&es_k, &machine_pub)?;
        init[37..85].copy_from_slice(&enc_machine_pub);

        let ss_k = s.mix_dh(machine_priv, control_pub)?;
        let tag = s.encrypt_and_hash(&ss_k, &[])?;
        init[85..101].copy_from_slice(&tag);

        Ok((Self { s, e_priv, machine_priv: *machine_priv }, init))
    }

    /// Process server's 51-byte response message and return transport keys (tx=c1, rx=c2).
    pub fn finish(self, resp: &[u8]) -> Result<([u8; 32], [u8; 32])> {
        if resp.len() != 51 {
            bail!("expected 51-byte handshake response, got {}", resp.len());
        }
        if resp[0] == MSG_ERROR {
            let len = u16::from_be_bytes([resp[1], resp[2]]) as usize;
            let msg = String::from_utf8_lossy(&resp[3..(3 + len).min(resp.len())]).into_owned();
            bail!("control server refused Noise handshake: {}", msg);
        }
        if resp[0] != MSG_RESPONSE || u16::from_be_bytes([resp[1], resp[2]]) as usize != 48 {
            bail!("invalid Noise handshake response header");
        }
        let mut s = self.s;
        let server_epub: &[u8; 32] = resp[3..35].try_into().unwrap();
        let tag = &resp[35..51];
        s.mix_hash(server_epub);
        s.mix_dh(&self.e_priv, server_epub)?; // ee (mutates ck; cipher unused)
        let se_k = s.mix_dh(&self.machine_priv, server_epub)?; // se
        let payload = s.decrypt_and_hash(&se_k, tag)?;
        if !payload.is_empty() {
            bail!("unexpected non-empty handshake payload");
        }
        Ok(s.split())
    }
}

/// Server-side helper (used in unit tests to verify protocol math).
#[cfg(test)]
fn server_handshake_initiation(resp_buf_init: &[u8], server_priv: &[u8; 32]) -> (SymmetricState, [u8; 32], [u8; 51]) {
    let mut s = SymmetricState::new();
    let ver = u16::from_be_bytes([resp_buf_init[0], resp_buf_init[1]]);
    let mut prologue = PROLOGUE_PREFIX.to_vec();
    prologue.extend_from_slice(ver.to_string().as_bytes());
    s.mix_hash(&prologue);
    let server_pub = crate::keys::public_from_private(server_priv);
    s.mix_hash(&server_pub);
    let e_pub: &[u8; 32] = resp_buf_init[5..37].try_into().unwrap();
    s.mix_hash(e_pub);
    let es_k = s.mix_dh(server_priv, e_pub).unwrap();
    let mp = s.decrypt_and_hash(&es_k, &resp_buf_init[37..85]).unwrap();
    let mp_arr: [u8; 32] = mp.try_into().unwrap();
    let ss_k = s.mix_dh(server_priv, &mp_arr).unwrap();
    let t = s.decrypt_and_hash(&ss_k, &resp_buf_init[85..101]).unwrap();
    assert!(t.is_empty());
    // respond: <- e, ee, se
    let se_priv = crate::keys::generate_private_key();
    let se_pub = crate::keys::public_from_private(&se_priv);
    let mut resp = [0u8; 51];
    resp[0] = MSG_RESPONSE;
    resp[1..3].copy_from_slice(&48u16.to_be_bytes());
    resp[3..35].copy_from_slice(&se_pub);
    s.mix_hash(&se_pub);
    s.mix_dh(&se_priv, e_pub).unwrap(); // ee (mutates ck)
    let se_k = s.mix_dh(&se_priv, &mp_arr).unwrap(); // se = X25519(se_priv, machine_pub)
    let tag = s.encrypt_and_hash(&se_k, &[]).unwrap();
    resp[35..51].copy_from_slice(&tag);
    (s, server_pub, resp)
}

/// Wrap any bidirectional async stream into a framed Noise transport stream.
/// Returns a DuplexStream end suitable for hyper over TokioIo.
pub fn spawn_noise_transport<S>(stream: S, tx_key: [u8; 32], rx_key: [u8; 32]) -> DuplexStream
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (user_end, bridge_end) = tokio::io::duplex(256 * 1024);
    tokio::spawn(run_noise_bridge(stream, bridge_end, tx_key, rx_key));
    user_end
}

async fn run_noise_bridge<S>(stream: S, bridge_end: DuplexStream, tx_key: [u8; 32], rx_key: [u8; 32])
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (mut net_r, mut net_w) = tokio::io::split(stream);
    let (mut plain_r, mut plain_w) = tokio::io::split(bridge_end);
    let tx_cipher = chp(&tx_key);
    let rx_cipher = chp(&rx_key);
    let mut tx_counter: u64 = 0;
    let mut rx_counter: u64 = 0;
    let mut plain_buf = vec![0u8; MAX_PLAINTEXT_SIZE];

    loop {
        tokio::select! {
            r = plain_r.read(&mut plain_buf) => {
                match r {
                    Ok(0) | Err(_) => {
                        let _ = net_w.shutdown().await;
                        break;
                    }
                    Ok(n) => {
                        let mut frames = Vec::with_capacity(n + 64);
                        for chunk in plain_buf[..n].chunks(MAX_PLAINTEXT_SIZE) {
                            let mut body = chunk.to_vec();
                            let tag = match tx_cipher.encrypt_in_place_detached(Nonce::from_slice(&record_nonce(tx_counter)), &[], &mut body) {
                                Ok(t) => t,
                                Err(_) => return,
                            };
                            tx_counter = tx_counter.wrapping_add(1);
                            let ct_len = body.len() + 16;
                            frames.push(MSG_RECORD);
                            frames.extend_from_slice(&(ct_len as u16).to_be_bytes());
                            frames.extend_from_slice(&body);
                            frames.extend_from_slice(&tag);
                        }
                        if net_w.write_all(&frames).await.is_err() {
                            break;
                        }
                    }
                }
            }
            frame_res = read_one_frame(&mut net_r) => {
                match frame_res {
                    Ok((MSG_RECORD, body)) => {
                        if body.len() < 16 || body.len() > MAX_CIPHERTEXT_SIZE || rx_counter == u64::MAX {
                            let _ = plain_w.shutdown().await;
                            break;
                        }
                        let mut pt = body[..body.len() - 16].to_vec();
                        let tag = Tag::from_slice(&body[body.len() - 16..]);
                        let nonce = record_nonce(rx_counter);
                        rx_counter = rx_counter.wrapping_add(1);
                        if rx_cipher.decrypt_in_place_detached(Nonce::from_slice(&nonce), &[], &mut pt, tag).is_err() {
                            let _ = plain_w.shutdown().await;
                            break;
                        }
                        if !pt.is_empty() && plain_w.write_all(&pt).await.is_err() {
                            break;
                        }
                    }
                    Ok((_t, _body)) => {
                        let _ = plain_w.shutdown().await;
                        break;
                    }
                    Err(_) => {
                        let _ = plain_w.shutdown().await;
                        break;
                    }
                }
            }
        }
    }
}

async fn read_one_frame<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<(u8, Vec<u8>)> {
    let mut hdr = [0u8; 3];
    r.read_exact(&mut hdr).await?;
    let len = u16::from_be_bytes([hdr[1], hdr[2]]) as usize;
    if len > MAX_CIPHERTEXT_SIZE {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "noise frame too large"));
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body).await?;
    Ok((hdr[0], body))
}

pub async fn read_response_message<S: AsyncRead + Unpin>(r: &mut S) -> Result<[u8; 51]> {
    let mut hdr = [0u8; 3];
    tokio::time::timeout(std::time::Duration::from_secs(15), r.read_exact(&mut hdr))
        .await
        .context("timeout reading Noise response header")??;
    if hdr[0] == MSG_ERROR {
        let len = u16::from_be_bytes([hdr[1], hdr[2]]) as usize;
        let mut body = vec![0u8; len];
        r.read_exact(&mut body).await?;
        bail!("control server error during Noise handshake: {}", String::from_utf8_lossy(&body));
    }
    if hdr[0] != MSG_RESPONSE || u16::from_be_bytes([hdr[1], hdr[2]]) != 48 {
        bail!("unexpected Noise response header: type={} len={}", hdr[0], u16::from_be_bytes([hdr[1], hdr[2]]));
    }
    let mut out = [0u8; 51];
    out[..3].copy_from_slice(&hdr);
    tokio::time::timeout(std::time::Duration::from_secs(15), r.read_exact(&mut out[3..]))
        .await
        .context("timeout reading Noise response body")??;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hkdf_vector() {
        // Cross-checked with Python hashlib.blake2s HMAC HKDF:
        // secret=b"test-secret", salt=b"salt", info=b"" -> 64 bytes
        let got = hkdf_blake2s(b"test-secret", b"salt", 64);
        let expected = hex::decode("893e9ecb17d05ec11762462d0fdc821c2c8f973828a65d9f0eadf44050173ad62825795831ee5bd23eca19eed0a18f9b15e128c8269b35a8286c8f20edfafbd7").unwrap();
        assert_eq!(got, expected);
    }

    #[test]
    fn test_noise_handshake_math() {
        let machine_priv = crate::keys::generate_private_key();
        let server_priv = crate::keys::generate_private_key();
        let server_pub = crate::keys::public_from_private(&server_priv);
        let (hs, init) = InitiatorHandshake::new(&machine_priv, &server_pub, 154).unwrap();
        let (s, _, resp) = server_handshake_initiation(&init, &server_priv);
        let (c_tx, c_rx) = hs.finish(&resp).unwrap();
        let (s_rx, s_tx) = s.split(); // server uses c1 for rx, c2 for tx (client c1 tx, c2 rx)
        assert_eq!(c_tx, s_rx);
        assert_eq!(c_rx, s_tx);
        // Check transport encryption roundtrip via bridge over duplex
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let (client_wire, server_wire) = tokio::io::duplex(64 * 1024);
            let c_dup = spawn_noise_transport(client_wire, c_tx, c_rx);
            // server uses swapped keys (s_tx for writing, s_rx for reading)
            let s_dup = spawn_noise_transport(server_wire, s_tx, s_rx);
            let (mut cr, mut cw) = tokio::io::split(c_dup);
            let (mut sr, mut sw) = tokio::io::split(s_dup);
            let msg = b"POST /machine/register HTTP/2.0 test";
            cw.write_all(msg).await.unwrap();
            let mut b = vec![0u8; msg.len()];
            sr.read_exact(&mut b).await.unwrap();
            assert_eq!(&b, msg);
            sw.write_all(&vec![7u8; 10000]).await.unwrap(); // > one noise record
            let mut big = vec![0u8; 10000];
            cr.read_exact(&mut big).await.unwrap();
            assert!(big.iter().all(|&x| x == 7));
        });
    }
}
