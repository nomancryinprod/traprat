<p align="center">
  <img src="docs/media/traprat_logo_y2k.jpg" alt="TRAPRAT" width="680" />
</p>

# Traprat

[English](README.md) | **ภาษาไทย**

**Honeypot เขาวงกตเผา Token ไร้ที่สิ้นสุด** เขียนด้วย **Nomancry (`nc`)** ล้วน 100% — **ไม่มี Python, ไม่มี FFI, ไม่มี Proc** (ไบนารี `493 KB`, **RAM คงที่ O(1) < 1 MB**) ดัก AI scanner ข้าม 12 บริการจำลองที่ตรวจ HMAC และลูป `/v1/dump/<cursor>` ไม่รู้จบ ได้แรงบันดาลใจจาก [colombo-77/Trapman](https://github.com/colombo-77/Trapman) ([`NOTICE`](NOTICE))

![Traprat Token-Burn Demo](docs/media/traprat_token_burn_preview.gif)

> วิดีโอเต็ม: [`traprat_token_burn_demo.mp4`](docs/media/traprat_token_burn_demo.mp4) · Split-screen: [`dual_split_token_burn.png`](docs/media/dual_split_token_burn.png) · TUI: [`tui_token_burn_live.png`](docs/media/tui_token_burn_live.png)

## เริ่มใช้งานด่วน

```bash
nc check && nc build -o traprat

TRAPRAT_DOMAIN="trap.yourdomain.com" \
TRAPRAT_HEALTH_ENABLED="1" \
TRAPRAT_ADMIN_TOKEN="$(openssl rand -hex 24)" \
./traprat
```

ค่าเริ่มต้นผูกที่ `127.0.0.1:8088` มีเทมเพลต Nginx, Caddy, Cloudflare Tunnel, systemd และ Docker พร้อมใน `deploy/` กับ `docker-compose.yml`

## ต่อเข้ากับเว็บของคุณ

**แบบ A — แยกซับโดเมน (แนะนำ)** ตั้ง Wildcard DNS (`trap.yourdomain.com`, `*.trap.yourdomain.com`):

```nginx
server {
    listen 443 ssl http2;
    server_name trap.yourdomain.com *.trap.yourdomain.com;
    location / {
        proxy_pass http://127.0.0.1:8088;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_buffering off;
    }
}
```

**แบบ B — ดักเฉพาะ path หลอกบนเว็บเดิม**

```nginx
location ~ ^/(\.env|wp-admin|backup|api/internal/debug) {
    proxy_pass http://127.0.0.1:8088;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $remote_addr;
}
```

ใส่ `Disallow: /api/internal/debug` ใน `robots.txt` หรือลิงก์ซ่อนเพื่อล่อเฉพาะบอท (อย่าเปิด `/__traprat/*` ออกสาธารณะ)

## เชื่อมต่อระบบอื่น (Pure `nc` ไม่ใช้ Python)

Endpoint มอนิเตอร์จะซ่อนอยู่ (`404`) จนกว่าจะเปิดใช้งาน:

- `GET /__traprat/healthz` — เช็กสถานะ (`TRAPRAT_HEALTH_ENABLED=1` หรือ Bearer token)
- `GET /__traprat/metrics` — Prometheus metrics (Bearer `TRAPRAT_ADMIN_TOKEN`)
- `GET /__traprat/summary` — JSON summary (Bearer `TRAPRAT_ADMIN_TOKEN`)

ส่งออกแจ้งเตือนจาก `events.jsonl` ผ่าน `./traprat` โดยตรง (ไม่พึ่ง Python):

```bash
# พิมพ์ CEF สำหรับ Splunk / Wazuh / QRadar
TRAPRAT_MODE=export TRAPRAT_EXPORT_FORMAT=cef TRAPRAT_MIN_SUSPICION=70 ./traprat

# Webhook JSON (มีฟิลด์ text/content พร้อมส่งเข้า Slack, Discord, n8n)
TRAPRAT_MODE=export TRAPRAT_EXPORT_FORMAT=webhook TRAPRAT_MIN_SUSPICION=70 ./traprat \
  | while read -r payload; do
      curl -sf -H "Content-Type: application/json" -d "$payload" "$WEBHOOK_URL"
    done
```

## โหมด & ตัวแปรหลัก

- **โหมด (`TRAPRAT_MODE`):** `serve` (ค่าเริ่มต้น), `tui`, `report`, `trace` (`TRAPRAT_TOKEN=...`), `export` (`cef` | `webhook`)
- **Env:** `TRAPRAT_HOST` (`127.0.0.1`), `TRAPRAT_PORT` (`8088`), `TRAPRAT_DOMAIN`, `TRAPRAT_EVENTS_FILE` (`events.jsonl`), `TRAPRAT_SECRET_FILE` (`traprat.secret`), `TRAPRAT_RATE_BURST` (`30`), `TRAPRAT_RATE_PER_SEC` (`10`), `TRAPRAT_MAX_TARPIT_MS` (`200`), `TRAPRAT_HEALTH_ENABLED` (`0`), `TRAPRAT_ADMIN_TOKEN`, `TRAPRAT_EXPORT_FORMAT` (`cef`), `TRAPRAT_MIN_SUSPICION` (`0`), `TRAPRAT_MIN_BYTES` (`0`)

## ตัวเลขทดสอบจริง

Unit tests `25/25` PASS · E2E `8/8` PASS · ไบนารี `493 KB` · RSS `544–900 KB` · เผาได้ **130.9 KB / ~32.7k tokens** จากการจำลอง 19 requests
