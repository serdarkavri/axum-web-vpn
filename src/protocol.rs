use chacha20poly1305::{
    aead::Aead,
    ChaCha20Poly1305, Nonce,
};
use sha2::{Digest, Sha256};
use std::net::Ipv4Addr;
use x25519_dalek::{PublicKey, StaticSecret};

pub const PKT_HANDSHAKE_INIT: u8 = 0x01;
pub const PKT_HANDSHAKE_RESP: u8 = 0x02;
pub const PKT_DATA: u8 = 0x03;
pub const PKT_KEEPALIVE: u8 = 0x04;
pub const MTU: u16 = 1380;

pub const CMD_OPEN: u8 = 0x01;
pub const CMD_DATA: u8 = 0x02;
pub const CMD_CLOSE: u8 = 0x03;

pub fn psk_header_token(psk: &[u8]) -> String {
    let hash: [u8; 32] = Sha256::digest(psk).into();
    hash.iter().map(|b| format!("{:02x}", b)).collect()
}

pub fn derive_session_key(my_secret: &StaticSecret, peer_pub: &PublicKey, psk: &[u8]) -> [u8; 32] {
    let shared = my_secret.diffie_hellman(peer_pub);
    let mut hasher = Sha256::new();
    hasher.update(shared.as_bytes());
    hasher.update(psk);
    hasher.finalize().into()
}

pub fn make_nonce(counter: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[4..12].copy_from_slice(&counter.to_le_bytes());
    nonce
}

pub fn encrypt_data(cipher: &ChaCha20Poly1305, counter: u64, plaintext: &[u8]) -> Option<Vec<u8>> {
    let nonce_bytes = make_nonce(counter);
    let ct = cipher.encrypt(Nonce::from_slice(&nonce_bytes), plaintext).ok()?;
    let mut frame = Vec::with_capacity(9 + ct.len());
    frame.push(PKT_DATA);
    frame.extend_from_slice(&counter.to_le_bytes());
    frame.extend_from_slice(&ct);
    Some(frame)
}

pub fn decrypt_data(cipher: &ChaCha20Poly1305, frame: &[u8], last_counter: &mut u64) -> Option<Vec<u8>> {
    if frame.len() <= 9 || frame[0] != PKT_DATA {
        return None;
    }
    let cnt = u64::from_le_bytes(frame[1..9].try_into().ok()?);
    if cnt <= *last_counter {
        return None;
    }
    let nonce_bytes = make_nonce(cnt);
    let pt = cipher.decrypt(Nonce::from_slice(&nonce_bytes), &frame[9..]).ok()?;
    *last_counter = cnt;
    Some(pt)
}

pub fn encode_proxy_msg(cmd: u8, stream_id: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(cmd);
    out.extend_from_slice(&stream_id.to_le_bytes());
    out.extend_from_slice(payload);
    out
}

pub fn decode_proxy_msg(data: &[u8]) -> Option<(u8, u32, &[u8])> {
    if data.len() < 5 {
        return None;
    }
    let cmd = data[0];
    let stream_id = u32::from_le_bytes(data[1..5].try_into().ok()?);
    Some((cmd, stream_id, &data[5..]))
}

pub fn extract_ipv4_dst(pkt: &[u8]) -> Option<Ipv4Addr> {
    if pkt.len() < 20 || (pkt[0] >> 4) != 4 {
        return None;
    }
    Some(Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]))
}

pub fn extract_ipv4_src(pkt: &[u8]) -> Option<Ipv4Addr> {
    if pkt.len() < 20 || (pkt[0] >> 4) != 4 {
        return None;
    }
    Some(Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]))
}
