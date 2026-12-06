use crate::protocol::{
    decode_proxy_msg, decrypt_data, derive_session_key, encode_proxy_msg, encrypt_data,
    psk_header_token, CMD_CLOSE, CMD_DATA, CMD_OPEN, PKT_DATA, PKT_HANDSHAKE_INIT,
    PKT_HANDSHAKE_RESP, PKT_KEEPALIVE,
};
use chacha20poly1305::{aead::KeyInit, ChaCha20Poly1305};
use dashmap::DashMap;
use futures_util::{SinkExt, StreamExt};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::{
    client::IntoClientRequest,
    http::HeaderValue,
    Message,
};
use tokio_tungstenite::connect_async;
use tracing::{error, info};
use x25519_dalek::{PublicKey, StaticSecret};

pub async fn run(
    url: String,
    bind: String,
    psk: String,
    host: Option<String>,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut req = url.as_str().into_client_request()?;
    let token = psk_header_token(psk.as_bytes());
    req.headers_mut().insert("X-Tunnel-Key", HeaderValue::from_str(&token)?);
    if let Some(h) = host {
        req.headers_mut().insert("Host", HeaderValue::from_str(&h)?);
    }

    let (ws_stream, _) = connect_async(req).await?;
    info!("Şifreli WebSocket tüneli kuruldu: {}", url);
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
    let session_key = derive_session_key(&my_secret, &PublicKey::from(peer_pub_bytes), psk.as_bytes());
    let cipher = Arc::new(ChaCha20Poly1305::new((&session_key).into()));

    let streams: Arc<DashMap<u32, mpsc::Sender<Vec<u8>>>> = Arc::new(DashMap::new());
    let (ws_out_tx, mut ws_out_rx) = mpsc::channel::<Vec<u8>>(1024);

    let cipher_out = Arc::clone(&cipher);
    tokio::spawn(async move {
        let mut tx_counter = 1u64;
        let mut keepalive = tokio::time::interval(Duration::from_secs(25));
        loop {
            tokio::select! {
                Some(plain_msg) = ws_out_rx.recv() => {
                    if let Some(frame) = encrypt_data(&cipher_out, tx_counter, &plain_msg) {
                        tx_counter += 1;
                        if ws_tx.send(Message::Binary(frame.into())).await.is_err() {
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

    let streams_in = Arc::clone(&streams);
    tokio::spawn(async move {
        let mut last_rx_cnt = 0u64;
        while let Some(Ok(msg)) = ws_rx.next().await {
            if let Message::Binary(data) = msg {
                if data.is_empty() || data[0] == PKT_KEEPALIVE {
                    continue;
                }
                if data[0] == PKT_DATA {
                    if let Some(pt) = decrypt_data(&cipher, &data, &mut last_rx_cnt) {
                        if let Some((cmd, stream_id, payload)) = decode_proxy_msg(&pt) {
                            match cmd {
                                CMD_DATA => {
                                    if let Some(tx) = streams_in.get(&stream_id).map(|r| r.clone()) {
                                        let _ = tx.send(payload.to_vec()).await;
                                    }
                                }
                                CMD_CLOSE => {
                                    streams_in.remove(&stream_id);
                                }
                                _ => {}
                            }
                        }
                    }
                }
            }
        }
        error!("WebSocket bağlantısı kapandı.");
    });

    let listener = TcpListener::bind(&bind).await?;
    let next_id = Arc::new(AtomicU32::new(1));
    info!("Rootsuz SOCKS5 Proxy hazır -> socks5://{}", bind);

    loop {
        let (socket, _) = listener.accept().await?;
        let streams_map = Arc::clone(&streams);
        let out_tx = ws_out_tx.clone();
        let id_gen = Arc::clone(&next_id);

        tokio::spawn(async move {
            let _ = handle_socks5_conn(socket, streams_map, out_tx, id_gen).await;
        });
    }
}

async fn handle_socks5_conn(
    mut tcp: TcpStream,
    streams: Arc<DashMap<u32, mpsc::Sender<Vec<u8>>>>,
    out_tx: mpsc::Sender<Vec<u8>>,
    next_id: Arc<AtomicU32>,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut head = [0u8; 2];
    tcp.read_exact(&mut head).await?;
    if head[0] != 0x05 {
        return Ok(());
    }
    let mut methods = vec![0u8; head[1] as usize];
    tcp.read_exact(&mut methods).await?;
    tcp.write_all(&[0x05, 0x00]).await?;

    let mut req = [0u8; 4];
    tcp.read_exact(&mut req).await?;
    if req[1] != 0x01 {
        tcp.write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await?;
        return Ok(());
    }

    let host = match req[3] {
        0x01 => {
            let mut ip = [0u8; 4];
            tcp.read_exact(&mut ip).await?;
            Ipv4Addr::from(ip).to_string()
        }
        0x03 => {
            let mut len = [0u8; 1];
            tcp.read_exact(&mut len).await?;
            let mut dom = vec![0u8; len[0] as usize];
            tcp.read_exact(&mut dom).await?;
            String::from_utf8_lossy(&dom).to_string()
        }
        0x04 => {
            let mut ip = [0u8; 16];
            tcp.read_exact(&mut ip).await?;
            Ipv6Addr::from(ip).to_string()
        }
        _ => return Ok(()),
    };

    let mut port_buf = [0u8; 2];
    tcp.read_exact(&mut port_buf).await?;
    let port = u16::from_be_bytes(port_buf);
    let target = format!("{}:{}", host, port);

    tcp.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await?;

    let stream_id = next_id.fetch_add(1, Ordering::Relaxed);
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(256);
    streams.insert(stream_id, tx);

    if out_tx.send(encode_proxy_msg(CMD_OPEN, stream_id, target.as_bytes())).await.is_err() {
        streams.remove(&stream_id);
        return Ok(());
    }

    let (mut r, mut w) = tcp.into_split();
    let out_r = out_tx.clone();
    let mut t_read = tokio::spawn(async move {
        let mut buf = [0u8; 8192];
        while let Ok(n) = r.read(&mut buf).await {
            if n == 0 { break; }
            if out_r.send(encode_proxy_msg(CMD_DATA, stream_id, &buf[..n])).await.is_err() {
                break;
            }
        }
    });

    let mut t_write = tokio::spawn(async move {
        while let Some(chunk) = rx.recv().await {
            if w.write_all(&chunk).await.is_err() {
                break;
            }
        }
    });

    tokio::select! {
        _ = (&mut t_read) => t_write.abort(),
        _ = (&mut t_write) => t_read.abort(),
    }

    streams.remove(&stream_id);
    let _ = out_tx.send(encode_proxy_msg(CMD_CLOSE, stream_id, &[])).await;
    Ok(())
}
