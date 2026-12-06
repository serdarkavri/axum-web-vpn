mod client;
mod protocol;
mod server;
mod socks5;
mod state;
mod tun_helper;

use clap::{Parser, Subcommand};
use std::net::Ipv4Addr;

#[derive(Parser)]
#[command(name = "axum-web-vpn", about = "Axum + CDN/Ters Proxy Uyumlu WebSocket (WSS) VPN")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// VPN sunucusunu, gizli tünel yolunu ve Web Panelini başlatır
    Server {
        #[arg(long, default_value = "127.0.0.1:8080")]
        bind: String,
        #[arg(long, default_value = "10.9.0.1")]
        tun_ip: Ipv4Addr,
        #[arg(long, env = "VPN_PSK", default_value = "degistir-gizli-anahtar")]
        psk: String,
        /// TUN arayüzü açmadan yalnızca rootsuz proxy tünelini çalıştırır
        #[arg(long, default_value_t = false)]
        no_tun: bool,
        /// Ters proxy / Cloudflare arkasında kullanılacak gizli WebSocket yolu
        #[arg(long, default_value = "/ws/stream")]
        ws_path: String,
        /// Yönetim paneli yolu (gizlemek için /panel-gizli gibi bir yol verin)
        #[arg(long, default_value = "/")]
        dashboard_path: String,
    },
    /// Rootlu TUN istemcisini başlatır
    Client {
        #[arg(long, default_value = "ws://127.0.0.1:8080/tunnel")]
        url: String,
        #[arg(long, env = "VPN_PSK", default_value = "degistir-gizli-anahtar")]
        psk: String,
        /// İsteğe bağlı özel Host başlığı (CDN / Ters Proxy yönlendirmesi için)
        #[arg(long)]
        host: Option<String>,
    },
    /// Termux / Rootsuz cihazlar için yerel SOCKS5 Proxy istemcisini başlatır
    Socks5 {
        #[arg(long, default_value = "ws://127.0.0.1:8080/ws/stream")]
        url: String,
        #[arg(long, default_value = "127.0.0.1:1080")]
        bind: String,
        #[arg(long, env = "VPN_PSK", default_value = "degistir-gizli-anahtar")]
        psk: String,
        /// İsteğe bağlı özel Host başlığı (CDN / Ters Proxy yönlendirmesi için)
        #[arg(long)]
        host: Option<String>,
    },
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt::init();
    let cli = Cli::parse();

    match cli.command {
        Commands::Server {
            bind,
            tun_ip,
            psk,
            no_tun,
            ws_path,
            dashboard_path,
        } => {
            server::run(bind, tun_ip, psk, no_tun, ws_path, dashboard_path).await?;
        }
        Commands::Client { url, psk, host } => {
            client::run(url, psk, host).await?;
        }
        Commands::Socks5 { url, bind, psk, host } => {
            socks5::run(url, bind, psk, host).await?;
        }
    }

    Ok(())
}
