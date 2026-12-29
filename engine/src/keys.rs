use anyhow::{bail, Context, Result};
use crypto_box::aead::AeadInPlace;
use crypto_box::{SalsaBox, Nonce};
use rand::RngCore;

/// Generate 32 random bytes (for Curve25519 private keys).
pub fn random_32() -> [u8; 32] {
    let mut b = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut b);
    b
}

/// Clamp X25519 private scalar (same as Go's curve25519 key generation).
pub fn generate_private_key() -> [u8; 32] {
    let mut k = random_32();
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;
    k
}

pub fn public_from_private(priv_bytes: &[u8; 32]) -> [u8; 32] {
    let sk = boringtun::x25519::StaticSecret::from(*priv_bytes);
    let pk = boringtun::x25519::PublicKey::from(&sk);
    pk.to_bytes()
}

pub fn prefixed_hex(prefix: &str, bytes: &[u8; 32]) -> String {
    format!("{}{}", prefix, hex::encode(bytes))
}

/// Parse a typed hex key such as "mkey:...", "nodekey:...", "discokey:..." or bare 64-char hex.
pub fn parse_hex_key(s: &str, expected_prefix: &str) -> Result<[u8; 32]> {
    let t = s.trim();
    let hex_part = if t.is_empty() {
        bail!("empty key");
    } else if expected_prefix.is_empty() && t.contains(':') {
        t.split_once(':').unwrap().1
    } else if let Some(rest) = t.strip_prefix(expected_prefix) {
        rest
    } else if let Some((_, _rest)) = t.split_once(':') {
        bail!("unexpected key prefix in '{}' (want {})", t.split_once(':').unwrap().0, expected_prefix);
    } else {
        t
    };
    if hex_part.len() != 64 {
        bail!("key hex must be 64 chars, got {}", hex_part.len());
    }
    let bytes = hex::decode(hex_part).context("invalid hex in key")?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Lenient parser for JSON fields that may be "", null, or a typed key.
pub fn parse_key_or_zero(s: &str) -> [u8; 32] {
    parse_hex_key(s, "").unwrap_or([0u8; 32])
}

/// NaCl box encryption: returns tag(16) || ciphertext.
pub fn box_encrypt_detached(their_pub: &[u8; 32], our_priv: &[u8; 32], nonce: &[u8; 24], plaintext: &[u8]) -> Result<Vec<u8>> {
    let bx = SalsaBox::new(
        &crypto_box::PublicKey::from_bytes(*their_pub),
        &crypto_box::SecretKey::from_bytes(*our_priv),
    );
    let mut buf = plaintext.to_vec();
    let tag = bx
        .encrypt_in_place_detached(Nonce::from_slice(nonce), b"", &mut buf)
        .map_err(|_| anyhow::anyhow!("NaCl box encryption failed"))?;
    let mut out = Vec::with_capacity(16 + buf.len());
    out.extend_from_slice(&tag);
    out.extend_from_slice(&buf);
    Ok(out)
}

/// NaCl box decryption of tag(16) || ciphertext.
pub fn box_decrypt_detached(their_pub: &[u8; 32], our_priv: &[u8; 32], nonce: &[u8; 24], sealed: &[u8]) -> Result<Vec<u8>> {
    if sealed.len() < 16 {
        bail!("NaCl box ciphertext too short");
    }
    let bx = SalsaBox::new(
        &crypto_box::PublicKey::from_bytes(*their_pub),
        &crypto_box::SecretKey::from_bytes(*our_priv),
    );
    let mut buf = sealed[16..].to_vec();
    bx.decrypt_in_place_detached(
        Nonce::from_slice(nonce),
        b"",
        &mut buf,
        crypto_box::Tag::from_slice(&sealed[..16]),
    )
    .map_err(|_| anyhow::anyhow!("NaCl box authentication failed"))?;
    Ok(buf)
}

/// Equivalent of Tailscale's key SealTo: nonce(24) || MAC(16) || ciphertext.
pub fn seal_to(our_priv: &[u8; 32], their_pub: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>> {
    let mut nonce = [0u8; 24];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let body = box_encrypt_detached(their_pub, our_priv, &nonce, plaintext)?;
    let mut out = Vec::with_capacity(24 + body.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&body);
    Ok(out)
}

/// Equivalent of OpenFrom: input nonce(24) || MAC(16) || ciphertext.
pub fn open_from(our_priv: &[u8; 32], their_pub: &[u8; 32], data: &[u8]) -> Result<Vec<u8>> {
    if data.len() < 24 + 16 {
        bail!("sealed message too short ({})", data.len());
    }
    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&data[..24]);
    box_decrypt_detached(their_pub, our_priv, &nonce, &data[24..])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_nacl_box_c_vector() {
        // Vector from Go's nacl/box TestBox (originally generated with C NaCl).
            // StaticSecret multiplies with clamping internally, matching curve25519.ScalarBaseMult:
        let raw_priv1 = [1u8; 32];
        let raw_priv2 = [2u8; 32];
        let sk1 = boringtun::x25519::StaticSecret::from(raw_priv1);
        let pub1 = boringtun::x25519::PublicKey::from(&sk1).to_bytes();
        let msg = [3u8; 64];
        let nonce = [4u8; 24];
        let got = box_encrypt_detached(&pub1, &raw_priv2, &nonce, &msg).unwrap();
        let expected = hex::decode("78ea30b19d2341ebbdba54180f821eec265cf86312549bea8a37652a8bb94f07b78a73ed1708085e6ddd0e943bbdeb8755079a37eb31d86163ce241164a47629c0539f330b4914cd135b3855bc2a2dfc").unwrap();
        assert_eq!(got, expected);
        let opened = box_decrypt_detached(&pub1, &raw_priv2, &nonce, &got).unwrap();
        assert_eq!(opened, msg);

        // Roundtrip seal_to/open_from with random keys.
        let a = generate_private_key();
        let b = generate_private_key();
        let ap = public_from_private(&a);
        let bp = public_from_private(&b);
        let sealed = seal_to(&a, &bp, b"hello tailscale").unwrap();
        assert_eq!(open_from(&b, &ap, &sealed).unwrap(), b"hello tailscale");
        assert_eq!(public_from_private(&b), bp);
    }

    #[test]
    fn test_hex_keys() {
        let k = random_32();
        let s = prefixed_hex("mkey:", &k);
        assert_eq!(parse_hex_key(&s, "mkey:").unwrap(), k);
        assert_eq!(parse_key_or_zero(""), [0u8; 32]);
        assert_eq!(parse_key_or_zero(&s), k);
    }
}
