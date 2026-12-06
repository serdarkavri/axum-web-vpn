# VPS Olmadan Ücretsiz Bulut Kurulumu (Koyeb / Render)

1. `axum-web-vpn` klasörünü kendi **GitHub** deponuza (private veya public) yükleyin.
2. **Koyeb** (koyeb.com) veya **Render** (render.com) üzerinde **New Web Service → GitHub Repo → Builder: Dockerfile** seçin.
3. Bölge olarak **Frankfurt (Almanya)** veya **Amsterdam** seçin.
4. Ortam Değişkenleri (Environment Variables) kısmına kendi şifrenizi ekleyin:
   - `VPN_PSK`: `COK_GUCLU_BIR_SIFRE`
   - `WS_PATH`: `/api/v2/stream`
   - `DASHBOARD_PATH`: `/panel-gizli-9x`
5. Deploy tamamlandığında platformun verdiği adresi (`https://uygulaman.koyeb.app`) Termux'ta `wss://` ile kullanın:
   ```bash
   ./target/release/axum-web-vpn socks5 \
     --url wss://uygulaman.koyeb.app/api/v2/stream \
     --bind 127.0.0.1:1080 \
     --psk "COK_GUCLU_BIR_SIFRE"
   ```
