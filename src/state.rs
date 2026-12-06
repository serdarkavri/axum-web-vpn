use crate::protocol::psk_header_token;
use dashmap::DashMap;
use serde::Serialize;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU64, AtomicU8, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::mpsc;

pub struct PeerSession {
    pub tx: mpsc::Sender<Vec<u8>>,
    pub bytes_tx: AtomicU64,
    pub bytes_rx: AtomicU64,
    pub connected_at: u64,
}

#[derive(Clone)]
pub struct AppState {
    pub psk: Vec<u8>,
    pub auth_token: String,
    pub tun_ip: Ipv4Addr,
    pub tun_enabled: bool,
    pub tun_tx: Option<mpsc::Sender<Vec<u8>>>,
    pub peers: Arc<DashMap<Ipv4Addr, Arc<PeerSession>>>,
    pub proxy_clients: Arc<AtomicUsize>,
    next_octet: Arc<AtomicU8>,
}

#[derive(Serialize)]
pub struct PeerStatus {
    pub vpn_ip: String,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
    pub connected_at: u64,
}

#[derive(Serialize)]
pub struct ServerStatus {
    pub server_tun_ip: String,
    pub tun_enabled: bool,
    pub active_peers: usize,
    pub active_proxy_clients: usize,
    pub peers: Vec<PeerStatus>,
}

impl AppState {
    pub fn new(psk: Vec<u8>, tun_ip: Ipv4Addr, tun_tx: Option<mpsc::Sender<Vec<u8>>>) -> Self {
        let auth_token = psk_header_token(&psk);
        Self {
            psk,
            auth_token,
            tun_ip,
            tun_enabled: tun_tx.is_some(),
            tun_tx,
            peers: Arc::new(DashMap::new()),
            proxy_clients: Arc::new(AtomicUsize::new(0)),
            next_octet: Arc::new(AtomicU8::new(2)),
        }
    }

    pub fn allocate_ip(&self) -> Option<Ipv4Addr> {
        let base = self.tun_ip.octets();
        for _ in 0..250 {
            let octet = self.next_octet.fetch_add(1, Ordering::Relaxed);
            if octet < 2 || octet == 255 {
                continue;
            }
            let candidate = Ipv4Addr::new(base[0], base[1], base[2], octet);
            if !self.peers.contains_key(&candidate) && candidate != self.tun_ip {
                return Some(candidate);
            }
        }
        None
    }

    pub fn now_unix() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    pub fn snapshot(&self) -> ServerStatus {
        let peers: Vec<PeerStatus> = self
            .peers
            .iter()
            .map(|entry| PeerStatus {
                vpn_ip: entry.key().to_string(),
                bytes_tx: entry.value().bytes_tx.load(Ordering::Relaxed),
                bytes_rx: entry.value().bytes_rx.load(Ordering::Relaxed),
                connected_at: entry.value().connected_at,
            })
            .collect();

        ServerStatus {
            server_tun_ip: if self.tun_enabled {
                self.tun_ip.to_string()
            } else {
                "Devre Dışı (--no-tun)".into()
            },
            tun_enabled: self.tun_enabled,
            active_peers: peers.len(),
            active_proxy_clients: self.proxy_clients.load(Ordering::Relaxed),
            peers,
        }
    }
}
