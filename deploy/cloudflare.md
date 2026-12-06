# Cloudflare CDN / Tunnel ile Gerçek IP Gizleme

## Yöntem 1: Cloudflare Proxy (Turuncu Bulut) + Caddy/Nginx
1. Cloudflare DNS'te `vpn.alanadiniz.com` A kaydını sunucu IP'nize yönlendirin ve **Proxy status: Proxied (Turuncu Bulut)** yapın.
2. Cloudflare SSL/TLS ayarını **Full (Strict)** seçin.
3. Cloudflare **Network** sekmesinden **WebSockets: ON** olduğundan emin olun.

## Yöntem 2: Cloudflare Tunnel (`cloudflared`) — Hiç Port Açmadan!
```bash
cloudflared tunnel --url http://127.0.0.1:8080
```
