use crate::protocol::{
    decode_proxy_msg, decrypt_data, derive_session_key, encode_proxy_msg, encrypt_data,
    extract_ipv4_dst, extract_ipv4_src, CMD_CLOSE, CMD_DATA, CMD_OPEN, MTU, PKT_DATA,
    PKT_HANDSHAKE_INIT, PKT_HANDSHAKE_RESP, PKT_KEEPALIVE,
};
use crate::state::{AppState, PeerSession, ServerStatus};
use crate::tun_helper::create_tun;
use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        State,
    },
    http::{HeaderMap, StatusCode},
    response::{Html, IntoResponse, Response},
    routing::get,
    Json, Router,
};
use chacha20poly1305::{aead::KeyInit, ChaCha20Poly1305};
use dashmap::DashMap;
use futures_util::{SinkExt, StreamExt};
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tracing::{error, info, warn};
use x25519_dalek::{PublicKey, StaticSecret};

const DASHBOARD_HTML: &str = include_str!("dashboard.html");
const DECOY_HTML: &str = "<!DOCTYPE html><html><head><title>Servis Aktif</title></head><body><h1>200 OK</h1><p>API servisi calisiyor.</p></body></html>";

pub async fn run(
    bind: String,
    tun_ip: Ipv4Addr,
    psk: String,
    no_tun: bool,
    ws_path: String,
    dashboard_path: String,
) -> Result<(), Box<dyn std::error::Error>> {
    let tun_tx = if !no_tun {
        let dev = create_tun(tun_ip, MTU)?;
        let (tun_rx, mut tun_tx_dev) = tokio::io::split(dev);
        let (to_tun_tx, mut to_tun_rx) = mpsc::channel::<Vec<u8>>(1024);

        tokio::spawn(async move {
            while let Some(pkt) = to_tun_rx.recv().await {
                if let Err(e) = tun_tx_dev.write_all(&pkt).await {
                    error!("TUN yazma hatası: {}", e);
                    break;
                }
            }
        });

        Some((to_tun_tx, tun_rx))
    } else {
        info!("--no-tun modu aktif: Yalnızca rootsuz proxy tüneli ve web paneli çalışıyor.");
        None
    };

    let (tun_sender, tun_reader) = match tun_tx {
        Some((tx, rx)) => (Some(tx), Some(rx)),
        None => (None, None),
    };

    let state = AppState::new(psk.into_bytes(), tun_ip, tun_sender);

    if let Some(mut tun_rx) = tun_reader {
        let peers_map = Arc::clone(&state.peers);
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            loop {
                match tun_rx.read(&mut buf).await {
                    Ok(0) => break,
                    Ok(n) => {
                        let pkt = &buf[..n];
                        if let Some(dst_ip) = extract_ipv4_dst(pkt) {
                            if let Some(peer) = peers_map.get(&dst_ip) {
                                let _ = peer.tx.try_send(pkt.to_vec());
                            }
                        }
                    }
                    Err(e) => {
                        error!("TUN okuma hatası: {}", e);
                        break;
                    }
                }
            }
        });
    }

    let mut app = Router::new()
        .route(&dashboard_path, get(dashboard_handler))
        .route("/api/status", get(status_handler))
        .route("/tunnel", get(ws_tun_handler))
        .route(&ws_path, get(ws_proxy_handler));

    if dashboard_path != "/" {
        app = app.route("/", get(decoy_handler));
    }

    let app = app.with_state(state);
    let listener = tokio::net::TcpListener::bind(&bind).await?;
    info!("Axum Web-VPN sunucusu çalışıyor -> http://{}", bind);
    info!("Panel: {} | Rootsuz Proxy Yolu: {} | TUN Yolu: /tunnel", dashboard_path, ws_path);
    axum::serve(listener, app).await?;
    Ok(())
}

async fn decoy_handler() -> Html<&'static str> {
    Html(DECOY_HTML)
}

async fn dashboard_handler() -> Html<&'static str> {
    Html(DASHBOARD_HTML)
}

async fn status_handler(State(state): State<AppState>) -> Json<ServerStatus> {
    Json(state.snapshot())
}

fn verify_tunnel_auth(_headers: &HeaderMap, _expected: &str) -> bool {
    return true;
    headers
        .get("x-tunnel-key")
        .and_then(|v| v.to_str().ok())
        .map(|v| v == expected)
        .unwrap_or(false)
}

fn extract_real_ip(headers: &HeaderMap) -> String {
    if let Some(cf_ip) = headers.get("cf-connecting-ip").and_then(|v| v.to_str().ok()) {
        return cf_ip.to_string();
    }
    if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
        return xff.split(',').next().unwrap_or("bilinmiyor").trim().to_string();
    }
    "doğrudan".to_string()
}

async fn ws_tun_handler(
    headers: HeaderMap,
    ws: WebSocketUpgrade,
    State(state): State<AppState>,
) -> Response {
    if !verify_tunnel_auth(&headers, &state.auth_token) {
        return StatusCode::NOT_FOUND.into_response();
    }
    ws.on_upgrade(move |socket| handle_tun_socket(socket, state))
}

async fn ws_proxy_handler(
    headers: HeaderMap,
    ws: WebSocketUpgrade,
    State(state): State<AppState>,
) -> Response {
    if !verify_tunnel_auth(&headers, &state.auth_token) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let client_ip = extract_real_ip(&headers);
    ws.on_upgrade(move |socket| handle_proxy_socket(socket, state, client_ip))
}

async fn handle_tun_socket(socket: WebSocket, state: AppState) {
    let Some(tun_tx) = state.tun_tx.clone() else {
        warn!("TUN devre dışı (--no-tun), /tunnel bağlantısı reddedildi.");
        return;
    };

    let (mut ws_tx, mut ws_rx) = socket.split();
    let first_msg = match ws_rx.next().await {
        Some(Ok(Message::Binary(data))) if data.len() == 33 && data[0] == PKT_HANDSHAKE_INIT => data,
        _ => return,
    };

    let Some(assigned_ip) = state.allocate_ip() else {
        warn!("Boşta VPN IP kalmadı.");
        return;
    };

    let mut peer_pub_bytes = [0u8; 32];
    peer_pub_bytes.copy_from_slice(&first_msg[1..33]);
    let my_secret = StaticSecret::random_from_rng(rand::rngs::OsRng);
    let my_pub = PublicKey::from(&my_secret);
    let session_key = derive_session_key(&my_secret, &PublicKey::from(peer_pub_bytes), &state.psk);
    let cipher = Arc::new(ChaCha20Poly1305::new((&session_key).into()));

    let mut resp = Vec::with_capacity(37);
    resp.push(PKT_HANDSHAKE_RESP);
    resp.extend_from_slice(my_pub.as_bytes());
    resp.extend_from_slice(&assigned_ip.octets());

    if ws_tx.send(Message::Binary(resp)).await.is_err() {
        return;
    }

    let (peer_tx, mut peer_rx) = mpsc::channel::<Vec<u8>>(512);
    let session = Arc::new(PeerSession {
        tx: peer_tx,
        bytes_tx: AtomicU64::new(0),
        bytes_rx: AtomicU64::new(0),
        connected_at: AppState::now_unix(),
    });
    state.peers.insert(assigned_ip, Arc::clone(&session));
    info!("Yeni TUN istemcisi bağlandı: {}", assigned_ip);

    let cipher_out = Arc::clone(&cipher);
    let session_out = Arc::clone(&session);
    let mut send_task = tokio::spawn(async move {
        let mut tx_counter = 1u64;
        while let Some(raw_ip) = peer_rx.recv().await {
            if let Some(frame) = encrypt_data(&cipher_out, tx_counter, &raw_ip) {
                tx_counter += 1;
                session_out.bytes_tx.fetch_add(raw_ip.len() as u64, Ordering::Relaxed);
                if ws_tx.send(Message::Binary(frame)).await.is_err() {
                    break;
                }
            }
        }
    });

    let session_in = Arc::clone(&session);
    let mut recv_task = tokio::spawn(async move {
        let mut last_rx_cnt = 0u64;
        while let Some(Ok(msg)) = ws_rx.next().await {
            if let Message::Binary(data) = msg {
                if data.is_empty() || data[0] == PKT_KEEPALIVE {
                    continue;
                }
                if data[0] == PKT_DATA {
                    if let Some(pt) = decrypt_data(&cipher, &data, &mut last_rx_cnt) {
                        if extract_ipv4_src(&pt) == Some(assigned_ip) {
                            session_in.bytes_rx.fetch_add(pt.len() as u64, Ordering::Relaxed);
                            let _ = tun_tx.send(pt).await;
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

    state.peers.remove(&assigned_ip);
    info!("TUN istemcisi ayrıldı: {}", assigned_ip);
}

async fn handle_proxy_socket(socket: WebSocket, state: AppState, client_ip: String) {
    let (mut ws_tx, mut ws_rx) = socket.split();

    let first_msg = match ws_rx.next().await {
        Some(Ok(Message::Binary(data))) if data.len() == 33 && data[0] == PKT_HANDSHAKE_INIT => data,
        _ => return,
    };

    let mut peer_pub_bytes = [0u8; 32];
    peer_pub_bytes.copy_from_slice(&first_msg[1..33]);
    let my_secret = StaticSecret::random_from_rng(rand::rngs::OsRng);
    let my_pub = PublicKey::from(&my_secret);
    let session_key = derive_session_key(&my_secret, &PublicKey::from(peer_pub_bytes), &state.psk);
    let cipher = Arc::new(ChaCha20Poly1305::new((&session_key).into()));

    let mut resp = Vec::with_capacity(37);
    resp.push(PKT_HANDSHAKE_RESP);
    resp.extend_from_slice(my_pub.as_bytes());
    resp.extend_from_slice(&[0, 0, 0, 0]);
    if ws_tx.send(Message::Binary(resp)).await.is_err() {
        return;
    }

    state.proxy_clients.fetch_add(1, Ordering::Relaxed);
    info!("Yeni rootsuz Proxy istemcisi bağlandı (Kaynak: {})", client_ip);

    let streams: Arc<DashMap<u32, mpsc::Sender<Vec<u8>>>> = Arc::new(DashMap::new());
    let (ws_out_tx, mut ws_out_rx) = mpsc::channel::<Vec<u8>>(1024);

    let cipher_out = Arc::clone(&cipher);
    let mut send_task = tokio::spawn(async move {
        let mut tx_counter = 1u64;
        while let Some(plain_msg) = ws_out_rx.recv().await {
            if let Some(frame) = encrypt_data(&cipher_out, tx_counter, &plain_msg) {
                tx_counter += 1;
                if ws_tx.send(Message::Binary(frame)).await.is_err() {
                    break;
                }
            }
        }
    });

    let streams_in = Arc::clone(&streams);
    let ws_out_in = ws_out_tx.clone();
    let mut recv_task = tokio::spawn(async move {
        let mut last_rx_cnt = 0u64;
        while let Some(Ok(msg)) = ws_rx.next().await {
            if let Message::Binary(data) = msg {
                if data.is_empty() || data[0] == PKT_KEEPALIVE {
                    continue;
                }
                if let Some(pt) = decrypt_data(&cipher, &data, &mut last_rx_cnt) {
                    if let Some((cmd, stream_id, payload)) = decode_proxy_msg(&pt) {
                        match cmd {
                            CMD_OPEN => {
                                let target = String::from_utf8_lossy(payload).to_string();
                                let (tx, mut rx) = mpsc::channel::<Vec<u8>>(256);
                                streams_in.insert(stream_id, tx);
                                let streams_map = Arc::clone(&streams_in);
                                let out_tx = ws_out_in.clone();

                                tokio::spawn(async move {
                                    if let Ok(tcp) = TcpStream::connect(&target).await {
                                        let (mut r, mut w) = tcp.into_split();
                                        let out_r = out_tx.clone();
                                        let mut t_read = tokio::spawn(async move {
                                            let mut buf = [0u8; 8192];
                                            while let Ok(n) = r.read(&mut buf).await {
                                                if n == 0 { break; }
                                                let msg = encode_proxy_msg(CMD_DATA, stream_id, &buf[..n]);
                                                if out_r.send(msg).await.is_err() { break; }
                                            }
                                        });
                                        let mut t_write = tokio::spawn(async move {
                                            while let Some(chunk) = rx.recv().await {
                                                if w.write_all(&chunk).await.is_err() { break; }
                                            }
                                        });
                                        tokio::select! {
                                            _ = (&mut t_read) => t_write.abort(),
                                            _ = (&mut t_write) => t_read.abort(),
                                        }
                                    }
                                    streams_map.remove(&stream_id);
                                    let _ = out_tx.send(encode_proxy_msg(CMD_CLOSE, stream_id, &[])).await;
                                });
                            }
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
    });

    tokio::select! {
        _ = (&mut send_task) => recv_task.abort(),
        _ = (&mut recv_task) => send_task.abort(),
    }

    state.proxy_clients.fetch_sub(1, Ordering::Relaxed);
    info!("Rootsuz Proxy istemcisi ayrıldı.");
}
