<p align="center">
  <img src="docs/media/traprat_hero_banner.png" alt="Traprat — เขาวงกต honeypot เผา token ไม่รู้จบสำหรับดัก AI attack agents" width="100%" />
</p>

# Traprat

[English](README.md) | **ภาษาไทย**

**เขาวงกต honeypot เผา token ไม่รู้จบสำหรับดัก AI attack agents** ในเชิงเทคนิคมันคือ honeynet แบบ low-interaction และ viscous tarpit ที่เขียนด้วย Nomancry (`nc`) ล้วน 100% ไม่มี shell ไม่มีฐานข้อมูล และไม่มีระบบจริงอยู่เบื้องหลัง ทำหน้าที่ผลาญเวลาและ context token ของบอทหรือ AI agent ที่เข้ามาสแกนด้วยการป้อนเบาะแสใหม่ให้ทำต่ออยู่เสมอ โดยจำลองเครือข่ายภายในของบริษัทขนส่งห้องเย็นสมมติ (*Kestrel Freight*) ทุกบริการจะแกล้งหลุดข้อมูลออกมาทีละนิด ทั้งชื่อโฮสต์ที่ตรวจ HMAC ได้ข้าม 12 บริการองค์กร (`19,008` โฮสต์), honeytoken สิทธิ์ต่ำ, โน้ตส่งมอบงาน และหน้า `/v1/dump/<cursor>` ที่แบ่งหน้าไม่รู้จบ แต่ละเบาะแสที่หลุดใช้งานได้จริงและพาเปิดบริการถัดไปเรื่อยๆ ไม่มีวันจบ

คอมไพล์เป็นไบนารีขนาด `506 KB` ใช้ RAM ราว `1 MB` (`O(1)` memory) ไม่ต้องใช้ Python runtime ไม่ใช้ FFI ไม่เรียก subprocess และไม่มีการต่อเน็ตออกข้างนอก (`nc.toml` ปิด `Proc`, `Net`, `Net.Http`, `Net.Https` และ `FFI`) การวางหลัง Nginx, Caddy หรือ Cloudflare ใช้เพียงเพื่อทำ TLS และส่งต่อ IP จริงเมื่อขึ้นใช้งานสาธารณะเท่านั้น

🖥️ **Modern SOC TUI:** [Overview](#modern-soc-tui) · [Maze Tree](docs/media/tui_maze_tree.png) · [Agents Dossier](docs/media/tui_agents_dossier.png) · [Live Stream](docs/media/tui_live_stream.png)

ตัวอย่างเส้นทางการเจาะของ automated agent ข้ามเขาวงกต 12 บริการที่ตรวจ HMAC วาดจาก `events.jsonl` ด้วยชื่อโฮสต์สมมติ (`+3` หมายถึงมีโฮสต์ย่อยอีก 3 โฮสต์รวมอยู่ที่จุดนั้น):

<p align="center">
  <img src="docs/media/traprat_maze_graph.png" alt="กราฟเส้นทางในเขาวงกต Traprat วาดจาก events.jsonl แสดงจุดน้ำเงินที่ใช้ leaked token และเส้นแดงที่เจาะลึกที่สุด" width="100%" />
</p>

สร้างกราฟ SVG/PNG แบบนี้จากไฟล์ `events.jsonl` จริงของคุณเองได้ทันที (รองรับการปกปิดชื่อโดเมนจริงด้วย `--anonymize` และการสร้าง SVG ใช้เฉพาะ Python 3 standard library):

```bash
python3 scripts/render_maze_graph.py events.jsonl --anonymize --svg maze.svg --png maze.png
```

## Modern SOC TUI

<p align="center">
  <img src="docs/media/tui_token_burn_live.png" alt="หน้าจอ Traprat Modern SOC TUI — กราฟ sparkline, ผังเขาวงกต 12 บริการ, region heatmap, เกจ physics และ live event stream" width="100%" />
</p>

<table>
  <tr>
    <td align="center" width="33%">
      <a href="docs/media/tui_maze_tree.png">
        <img src="docs/media/tui_maze_tree.png" alt="Traprat TUI — ผัง Maze Tree แบบหลายชั้น" width="100%" />
      </a>
      <br /><sub><b>Maze Tree</b> · โครงสร้างการเจาะหลายชั้น &amp; เส้นทางลึกสุด</sub>
    </td>
    <td align="center" width="33%">
      <a href="docs/media/tui_agents_dossier.png">
        <img src="docs/media/tui_agents_dossier.png" alt="Traprat TUI — ตาราง Agents และ Dossier รายตัว" width="100%" />
      </a>
      <br /><sub><b>Agents Dossier</b> · จัดอันดับ Blocklist &amp; ยอดเผา token</sub>
    </td>
    <td align="center" width="33%">
      <a href="docs/media/tui_live_stream.png">
        <img src="docs/media/tui_live_stream.png" alt="Traprat TUI — Live Event Stream พร้อมช่องค้นหา" width="100%" />
      </a>
      <br /><sub><b>Live Stream</b> · ค้นหาสด กรองเหตุการณ์ &amp; กดดูรายละเอียดแถว</sub>
    </td>
  </tr>
</table>

เปิดใช้งานได้ทั้ง Pure Nomancry TUI ในตัว (ไม่ใช้ Python) และ Interactive Textual TUI แบบข้ามแพลตฟอร์ม (4 แท็บ: Overview, Maze Tree, Agents Dossier, Stream ค้นหาสด พร้อม Honeytoken Trace และส่งออกกราฟ):

```bash
# Pure Nomancry TUI ในไบนารี (รีเฟรชทุก 200ms)
TRAPRAT_MODE=tui ./traprat

# Interactive Textual SOC TUI (อ่าน log จริง หรือลองเปิดโหมดจำลองทันที)
python3 scripts/traprat_tui.py --events events.jsonl
python3 scripts/traprat_tui.py --demo
```

## จุดเด่น

- **Pure `nc` sandbox:** `nc.toml` อนุญาตเฉพาะ `IO`, `Env`, `Clock`, `FS.Read`, `FS.Write`, `Crypto.Rng`, `Net.Listen` และ `Deception.Tarpit` โดยปิด `Proc`, `Net`, `Net.Http`, `Net.Https` และ `FFI`
- **เขาวงกตแฟร็กทัล RAM คงที่:** สร้างโฮสต์ที่ตรวจ HMAC ได้ `19,008` โฮสต์ข้าม 12 บริการจำลอง (`1,584` โฮสต์ต่อบริการด้วย coprime modular permutation) และหน้า `/v1/dump/*` แบบกำหนดได้จาก `traprat.secret` โดยไม่ใช้ฐานข้อมูล ตาราง rate limit และตาราง physics ใช้การวนทับแบบ `O(1)` ring-buffer (`512` ช่อง)
- **Cursor ป้องกันการปลอมแปลงและ `canary_id`:** ตรวจ HMAC tag ของ `/v1/dump/<cursor>` แบบ constant-time (cursor ปลอมตอบ `404`) ฝัง `canary_id` (`<brand>-cnr-<8hex>`) ที่ผูกกับ secret, node และหน้าไว้ในทุก dump page เพื่อตามรอยเมื่อข้อมูลหลุด สุ่มขนาดหน้าด้วย Irwin-Hall (`n=3`, `12..34` รายการ) และจัดเลข `sequence_num` ต่อเนื่อง
- **สลับหน้าตาและ schema ตาม secret:** สลับ persona หน้าแรก/ไฟล์ล่อได้ 3 แบบ และสลับ JSON schema ของ `/v1/dump/*` ได้ 3 แบบ (`records`, `entries`, `items`) จาก `traprat.secret`
- **Rate limit สองชั้นและ backpressure:** แยกโควตาทั่วไป (`30` burst, `10/s`) ออกจาก `/v1/dump/*` (`8` burst, `2/s`) หน่วงตามความลึกด้วยสูตรอิ่มตัวภายใต้ขอบเขต Little's Law และตัด delay เหลือ `0 ms` เมื่อ worker ยุ่ง `>= 75%`
- **ค่าเริ่มต้นปลอดภัย:** ส่ง `X-Robots-Tag: noindex, nofollow, noarchive` จากตัวเซิร์ฟเวอร์โดยตรง แยก `404` เป็น HTML สำหรับ path เว็บและ JSON สำหรับ path API ติดป้าย path สแกนเนอร์ขยะ (`/.git/`, `/wp-login`, traversal) เป็น `service: "bogon"` จำกัดขนาด `events.jsonl` ข้ามการรีสตาร์ท และไม่บันทึก query string

## สิ่งที่ต้องมี

- คอมไพเลอร์ Nomancry (`nc 4.4.0` หรือเข้ากันได้) สำหรับ build จากซอร์ส
- Nginx, Caddy หรือ Cloudflare ด้านหน้าเพื่อทำ TLS และทับ IP จริงของ client (แนะนำสำหรับการใช้งานจริง)
- Python 3 (ไม่บังคับ — ใช้เฉพาะตอนรัน `scripts/render_maze_graph.py`, `scripts/e2e_test.py` และ `scripts/strict_security_test.py`)

## เริ่มใช้งานด่วน

```bash
git clone https://github.com/nomancryinprod/traprat.git
cd traprat

nc check src/main.nc && nc build src/main.nc -o traprat

TRAPRAT_DOMAIN="trap.yourdomain.com" \
TRAPRAT_HEALTH_ENABLED="1" \
TRAPRAT_ADMIN_TOKEN="$(openssl rand -hex 24)" \
./traprat
```

ค่าเริ่มต้นผูกที่ `127.0.0.1:8088` หากต้องการสร้างชุดค่าเริ่มต้น `.env`, Nginx และ Caddy พร้อม secret และ admin token ใหม่:

```bash
TRAPRAT_MODE=init TRAPRAT_DOMAIN="trap.yourdomain.com" ./traprat
```

ไบนารี Linux x86_64 และ `SHA256SUMS.txt` ที่คอมไพล์แล้วอยู่ที่หน้า [v0.2.0 Release](https://github.com/nomancryinprod/traprat/releases/tag/v0.2.0) สคริปต์ติดตั้งและถอนการติดตั้งสำหรับ systemd อยู่ใน `scripts/install.sh` (รองรับ `--dry-run`) และ `scripts/uninstall.sh` (รองรับ `--purge`)

## วางหลัง Reverse Proxy หรือ WAF

แนะนำให้แยก Traprat ไปไว้บน wildcard subdomain เฉพาะ (`trap.yourdomain.com`, `*.trap.yourdomain.com`) เพื่อไม่ให้ปะปนกับเว็บหลักหรือกระทบ SEO และอย่าเปิด `/__traprat/*` ออกสู่สาธารณะ

ไฟล์ตั้งค่าใน `deploy/`:

- `deploy/nginx-waf.conf`: ทดสอบกับ `nginx 1.22.1` แล้ว ตั้ง `limit_req_zone` (`10r/s` ทั่วไป, `2r/s` `/v1/dump/`), `limit_conn_zone` (`16` conn/IP), ตัด HTTP method ที่ไม่อนุญาตด้วย `444`, ทับ `X-Forwarded-For` และ `X-Real-IP` ด้วย `$remote_addr`, ล้าง `X-Client-Id` และตั้ง timeout กัน slowloris
- `deploy/waf-rules.md`: กฎ Cloudflare WAF และหมายเหตุการส่งต่อ IP จริง
- `deploy/k8s.yaml`: manifest Kubernetes แบบ non-root และ read-only rootfs
- `deploy/nginx.conf`, `deploy/Caddyfile`, `deploy/cloudflared.yml`, `deploy/traprat.service` และ `docker-compose.yml`: เทมเพลตการติดตั้งมาตรฐาน

## มอนิเตอร์ สร้างกราฟ และโหมด CLI

Endpoint ภายในจะตอบ `404` จนกว่าจะเปิดใช้งานหรือส่ง Bearer token ที่ถูกต้อง:

- `GET /__traprat/healthz`: เช็กสถานะ (`TRAPRAT_HEALTH_ENABLED=1` หรือ Bearer `TRAPRAT_ADMIN_TOKEN`)
- `GET /__traprat/metrics`: Prometheus metrics (Bearer `TRAPRAT_ADMIN_TOKEN`)
- `GET /__traprat/summary`: สรุปข้อมูลแบบ JSON (Bearer `TRAPRAT_ADMIN_TOKEN`)

ส่งออกแจ้งเตือนจาก `events.jsonl` โดยไม่ต้องใช้ Python:

```bash
# รูปแบบ CEF สำหรับ SIEM (Splunk, Wazuh, QRadar)
TRAPRAT_MODE=export TRAPRAT_EXPORT_FORMAT=cef TRAPRAT_MIN_SUSPICION=70 ./traprat

# รูปแบบ Webhook JSON (รองรับ Slack, Discord, n8n)
TRAPRAT_MODE=export TRAPRAT_EXPORT_FORMAT=webhook TRAPRAT_MIN_SUSPICION=70 ./traprat \
  | while read -r payload; do
      curl -sf -H "Content-Type: application/json" -d "$payload" "$WEBHOOK_URL"
    done
```

วาดกราฟเส้นทางการเจาะจาก `events.jsonl` (หรือทดสอบสร้างตัวอย่างด้วย `--demo`):

```bash
# สร้างไฟล์ SVG เดี่ยว (ไม่พึ่งพาไลบรารีภายนอก)
python3 scripts/render_maze_graph.py events.jsonl --anonymize --svg maze.svg

# สร้าง PNG ความละเอียดสูง + SVG โดยกรองเฉพาะ user-agent ที่ต้องการ
python3 scripts/render_maze_graph.py events.jsonl --agent "AutoRecon" --anonymize --svg maze.svg --png maze.png
```

### โหมด (`TRAPRAT_MODE`)

| โหมด | หน้าที่ |
|---|---|
| `serve` | รัน HTTP honeypot server (ค่าเริ่มต้น) |
| `init` | สร้าง secret, admin token, ตัวอย่าง `.env`, Nginx และ Caddy |
| `tui` | เปิดหน้าจอ terminal monitor อ่าน `events.jsonl` |
| `report` | สรุปรายงานภัยคุกคามจาก `events.jsonl` |
| `trace` | แกะรอย token ที่หลุด (`TRAPRAT_TOKEN=...`) กลับไปหาบริการและ slot |
| `export` | ส่งออกรายการที่กรองแล้วเป็น `cef` หรือ `webhook` จาก `events.jsonl` |
| `selftest` | ตรวจสอบ HMAC และค่าตั้งต้นแบบออฟไลน์ก่อนรันจริง |

### ตัวแปรสภาพแวดล้อม

| ตัวแปร | ค่าเริ่มต้น | หน้าที่ |
|---|---|---|
| `TRAPRAT_HOST` | `127.0.0.1` | ที่อยู่ที่ผูกพอร์ต |
| `TRAPRAT_PORT` | `8088` | พอร์ตที่เปิดรับ |
| `TRAPRAT_DOMAIN` | `kestrelfreight.localhost` | โดเมนฐานสำหรับตรวจโฮสต์ด้วย HMAC |
| `TRAPRAT_SECRET_FILE` | `traprat.secret` | ไฟล์ secret (สร้างให้อัตโนมัติถ้ายังไม่มี) |
| `TRAPRAT_EVENTS_FILE` | `events.jsonl` | ไฟล์บันทึก event |
| `TRAPRAT_MAX_EVENTS_BYTES` | `52428800` | เพดานขนาดไฟล์ log ข้ามรีสตาร์ท (`50 MB`, ใส่ `0` เพื่อปิด) |
| `TRAPRAT_RATE_BURST` | `30` | โควตา burst ทั่วไปต่อผู้เข้าชม |
| `TRAPRAT_RATE_PER_SEC` | `10` | อัตราเติมโควตาทั่วไปต่อวินาที |
| `TRAPRAT_DUMP_RATE_BURST` | `8` | โควตา burst สำหรับ `/v1/dump/*` |
| `TRAPRAT_DUMP_RATE_PER_SEC` | `2` | อัตราเติมโควตา `/v1/dump/*` ต่อวินาที |
| `TRAPRAT_MAX_TARPIT_MS` | `200` | เพดานการหน่วงต่อ request (คุมด้วยกฎ Little's Law) |
| `TRAPRAT_TRUST_XFF` | `1` | ตั้งเป็น `0` หากเปิดตรงไม่ผ่าน proxy เพื่อเมิน `X-Forwarded-For` และ `X-Client-Id` ที่ปลอมมา |
| `TRAPRAT_HEALTH_ENABLED` | `0` | ตั้งเป็น `1` เพื่อเปิด `/__traprat/healthz` โดยไม่ใช้ Bearer token |
| `TRAPRAT_ADMIN_TOKEN` | ว่าง | Bearer token สำหรับ `/__traprat/metrics` และ `/__traprat/summary` |
| `TRAPRAT_EXPORT_FORMAT` | `cef` | รูปแบบไฟล์ส่งออกของ `TRAPRAT_MODE=export` (`cef` หรือ `webhook`) |
| `TRAPRAT_MIN_SUSPICION` | `0` | กรองคะแนนความน่าสงสัยขั้นต่ำตอนส่งออก |
| `TRAPRAT_MIN_BYTES` | `0` | กรองขนาด response ขั้นต่ำตอนส่งออก |
| `TRAPRAT_WORKERS` | `8` | จำนวน worker pool (`1..64`) |
| `TRAPRAT_MAX_CONNECTIONS` | `1024` | จำนวน connection พร้อมกันสูงสุด (`64..8192`) |
| `TRAPRAT_MAX_VISITORS` | `512` | ขนาดตารางผู้เข้าชม ring-buffer (`64..16384`) |

## โครงสร้างโปรเจกต์

- `src/main.nc`: จัดการ HTTP server, rate limit สองชั้น, backpressure และโหมด CLI
- `src/token_burn.nc`: ตรวจ HMAC cursor, `canary_id`, ขนาดหน้า Irwin-Hall, `sequence_num` ต่อเนื่อง และสลับ 3 schema
- `src/services.nc`: วงจร 12 บริการ, สลับ 3 persona หน้าแรก/ไฟล์ล่อ, ตัวกรอง bogon path, `X-Robots-Tag` และแยก HTML/JSON `404`
- `src/physics.nc`: ให้คะแนนความผิดปกติ, หน่วงความลึก และตาราง `O(1)` ring-buffer
- `src/limiter.nc`: token bucket ต่อผู้เข้าชมพร้อมการวนทับแบบ `O(1)` ring-buffer
- `src/integration.nc`: endpoint มอนิเตอร์ที่ซ่อนไว้, constant-time auth check, ตัวกัน log เต็ม, ตัวส่งออก CEF/webhook และ `init` bundle
- `src/maze.nc`, `src/logger.nc`, `src/report.nc`, `src/tui.nc`: ระบบ HMAC โฮสต์/โทเคน, JSONL log, รายงาน และหน้าจอ TUI
- `deploy/`: Nginx WAF, Nginx มาตรฐาน, Caddy, Cloudflare Tunnel, systemd unit และกฎ WAF
- `scripts/`: `traprat_tui.py`, `render_maze_graph.py`, `install.sh`, `uninstall.sh`, `e2e_test.py` และ `strict_security_test.py`
- `SECURITY.md`, `CHANGELOG.md`, `.github/workflows/ci.yml`: นโยบายความปลอดภัย, บันทึกการเปลี่ยนแปลง และ CI

## การทดสอบ

```bash
nc check src/main.nc
nc test src/test_integration.nc
nc test src/test_token_burn.nc
nc test src/test_traprat.nc
python3 scripts/e2e_test.py
python3 scripts/strict_security_test.py
```

ผลทดสอบล่าสุดที่ยืนยันสำหรับ `v0.2.0`:

- `nc test`: ผ่าน `34/34` (`test_integration`: `5/5`, `test_token_burn`: `10/10`, `test_traprat`: `19/19`)
- `scripts/e2e_test.py`: ผ่าน `8/8`
- `scripts/strict_security_test.py`: ผ่าน `8/8` (`16/16` parallel requests, RSS `1000 KB`)
- ชุดตรวจเชิงป้องกันแบบเต็ม (`127.0.0.1`): ผ่าน `10/10` (`24/24` parallel requests, RSS `668 KB -> 1528 KB`)
- Nginx WAF E2E (`nginx 1.22.1`): `nginx -t` ผ่าน, `DELETE /` ถูกตัดด้วย `444` และการหมุน header ปลอมที่ `/v1/dump/*` โดน `429` ที่ขอบ
- ขนาดไบนารี: `506 KB`

## ข้อจำกัดที่ควรรู้

- **ป้องกันอย่างเดียว:** Traprat เป็นตัวล่อ ถ่วงเวลา และเก็บ log เท่านั้น ไม่ทำ hack-back ไม่ส่ง exploit กลับ และไม่กัน request ที่ยิงตรงไปหาแอปโปรดักชันโดยไม่ผ่านมัน
- **ยังไม่มี socket peer IP ใน `nc 4.4.0`:** โครงสร้าง `Request` ของ `nc` ยังไม่เปิดฟิลด์ `remote_addr` จึงควรวางหลัง Nginx, Caddy หรือ Cloudflare ที่ทับ `X-Forwarded-For` ด้วย IP จริง หากตั้ง `TRAPRAT_TRUST_XFF=0` โดยไม่มี proxy จะกันการปลอม header ได้ แต่ client ที่ใช้ `User-Agent` เดียวกันจะใช้ bucket ร่วมกัน
- **Token prefix ของ 12 บริการยังคงที่:** แม้ dump schema, record prefix, ชื่อ edge service และหน้าแรกจะสลับตาม `traprat.secret` แล้ว แต่ token prefix อย่าง `kfl_edi_` ยังคงเดิมไว้เพื่อความเข้ากันได้กับ test
- **Agent ที่ฉลาดพอสามารถหยุดเองได้:** หากระบบตรวจสอบคุณภาพข้อมูลแล้วพบว่าดึงไปไม่กี่หน้ายังไม่เจอข้อมูลจริง มันอาจเลิกติดตาม pagination ทันที
- **กำลังรับโหลดต่อโหนด:** ค่าเริ่มต้น (`8` workers, `512` ช่องผู้เข้าชม) เหมาะกับเครื่องเดียวหรือ homelab หากเจอ botnet ปริมาณสูงควรวาง WAF หรือ CDN กันด้านหน้า

## เครดิต

ได้แรงบันดาลใจทางแนวคิดจาก [colombo-77/Trapman](https://github.com/colombo-77/Trapman) ดูรายละเอียดเพิ่มเติมใน [`NOTICE`](NOTICE)
