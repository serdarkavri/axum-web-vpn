use crate::protocol::{
    decrypt_data, derive_session_key, encrypt_data, psk_header_token, MTU, PKT_DATA,
    PKT_HANDSHAKE_INIT, PKT_HANDSHAKE_RESP, PKT_KEEPALIVE,
};
use crate::tun_helper::create_tun;
use chacha20poly1305::{aead::KeyInit, ChaCha20Poly1305};
use futures_util::{SinkExt, StreamExt};
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_tungstenite::tungstenite::{
    client::IntoClientRequest,
    http::HeaderValue,
    Message,
};
use tokio_tungstenite::connect_async;
use tracing::{error, info};
use x25519_dalek::{PublicKey, StaticSecret};

pub async fn run(url: String, psk: String, host: Option<String>) -> Result<(), Box<dyn std::error::Error>> {
    let mut req = url.as_str().into_client_request()?;
    let token = psk_header_token(psk.as_bytes());
    req.headers_mut().insert("X-Tunnel-Key", HeaderValue::from_str(&token)?);
    if let Some(h) = host {
        req.headers_mut().insert("Host", HeaderValue::from_str(&h)?);
    }

    let (ws_stream, _) = connect_async(req).await?;
    info!("WebSocket bağlantısı kuruldu: {}", url);
    let (mut ws_tx, mut ws_rx) = ws_stream.split();

    let my_secret = StaticSecret::random_from_rng(rand::rngs::OsRng);
    let my_pub = PublicKey::from(&my_secret);

    let mut init_pkt = Vec::with_capacity(33);
    init_pkt.push(PKT_HANDSHAKE_INIT);
    init_pkt.extend_from_slice(my_pub.as_bytes());
    ws_tx.send(Message::Binary(init_pkt.into())).await?;

    let resp = match ws_rx.next().await {
        Some(Ok(Message::Binary(data))) if data.len() == 37 && data[0] == PKT_HANDSHAKE_RESP => data,
        _ => return Err("Sunucudan geçersiz el sıkışma yanıtı alındı".into()),
    };

    let mut peer_pub_bytes = [0u8; 32];
    peer_pub_bytes.copy_from_slice(&resp[1..33]);
    let assigned_ip = Ipv4Addr::new(resp[33], resp[34], resp[35], resp[36]);
    info!("Atanan VPN IP adresi: {}", assigned_ip);

    let session_key = derive_session_key(&my_secret, &PublicKey::from(peer_pub_bytes), psk.as_bytes());
    let cipher = Arc::new(ChaCha20Poly1305::new((&session_key).into()));

    let dev = create_tun(assigned_ip, MTU)?;
    let (mut tun_rx, mut tun_tx) = tokio::io::split(dev);

    let cipher_out = Arc::clone(&cipher);
    let tx_counter = Arc::new(AtomicU64::new(1));
    let mut send_task = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        let mut keepalive = tokio::time::interval(Duration::from_secs(25));
        loop {
            tokio::select! {
                res = tun_rx.read(&mut buf) => {
                    match res {
                        Ok(0) => break,
                        Ok(n) => {
                            let cnt = tx_counter.fetch_add(1, Ordering::Relaxed);
                            if let Some(frame) = encrypt_data(&cipher_out, cnt, &buf[..n]) {
                                if ws_tx.send(Message::Binary(frame.into())).await.is_err() {
                                    break;
                                }
                            }
                        }
                        Err(e) => {
                            error!("TUN okuma hatası: {}", e);
                            break;
                        }
                    }
                }
                _ = keepalive.tick() => {
                    if ws_tx.send(Message::Binary(vec![PKT_KEEPALIVE].into())).await.is_err() {
                        break;
                    }
                }
            }
        }
    });

    let mut recv_task = tokio::spawn(async move {
        let mut last_rx_cnt = 0u64;
        while let Some(Ok(msg)) = ws_rx.next().await {
            if let Message::Binary(data) = msg {
                if !data.is_empty() && data[0] == PKT_DATA {
                    if let Some(pt) = decrypt_data(&cipher, &data, &mut last_rx_cnt) {
                        if let Err(e) = tun_tx.write_all(&pt).await {
                            error!("TUN yazma hatası: {}", e);
                            break;
                        }
                    }
                }
            }
        }
    });

    tokio::select! {
        _ = (&mut send_task) => recv_task.abort(),
        _ = (&mut recv_task) => send_task.abort(),
    }

    Ok(())
}
