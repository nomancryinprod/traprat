<p align="center">
  <img src="docs/media/traprat_logo_y2k.jpg" alt="TRAPRAT — Honeypot เขาวงกตเผา Token" width="760" />
</p>

# Traprat

[English](README.md) | **ภาษาไทย**

Honeypot แบบเขาวงกตไร้ที่สิ้นสุด (**Endless Fractal Token-Burn & Context-Exhaustion Maze**) สำหรับดัก หน่วงเวลา และเผางบโทเค็นของ AI agent ที่เข้ามาสแกนหรือบุกโจมตี เขียนใหม่ทั้งหมดด้วยภาษา **Nomancry (`nc`)** ล้วน 100% — **ไม่มี Python, ไม่มี FFI, และไม่มี Proc** ในตัวไบนารี (`472 KB`, ใช้ RAM คงที่ O(1) ไม่ถึง `1 MB`) ได้แรงบันดาลใจด้านแนวคิดจาก [colombo-77/Trapman](https://github.com/colombo-77/Trapman) (ดูรายละเอียดเครดิตในไฟล์ `NOTICE`)

## ภาพรวมการทำงานจริง (Live Demo & Visual SOC TUI)

### ตัวอย่างการเผา Token แบบสองฝั่ง (Attacker AI Agent vs. Defender Traprat)

![Traprat Endless Fractal Token-Burn Demo](docs/media/traprat_token_burn_preview.gif)

> คลิปสาธิตฉบับเต็มพร้อมเสียงพากย์ภาษาไทยและซับไตเติล (`1280×720 @ 30fps`, `39.99s`): [`docs/media/traprat_token_burn_demo.mp4`](docs/media/traprat_token_burn_demo.mp4)

### มุมมองสองฝั่ง (Dual Split-Screen: ฝั่งบุกติดกับดัก 3^d vs ฝั่งป้องกัน RAM < 1 MB)

![Dual Split-Screen Token-Burn Showcase](docs/media/dual_split_token_burn.png)

### แดชบอร์ดเทอร์มินัล Pure Nomancry (`TRAPRAT_MODE=tui ./traprat`)

![Traprat Pure-NC Visual SOC TUI](docs/media/tui_token_burn_live.png)

## สิ่งที่ระบบทำ

- **Endless Fractal Token-Burn Engine (`src/token_burn.nc`)**:
  - **3-Way Coprime Fractal Fan-Out ($3^d$ Branching)**: ทุกคำขอที่ยืนยันตัวตนแล้วบนทั้ง 12 บริการจะถูกแทรก `deep_audit_dump_url` และ `related_shards` 3 กิ่งไปยังโฮสต์จริงที่ผ่าน HMAC ด้วย Coprime strides (`+257`, `+521`, `+887` mod `1584`) พร้อม `auth_header`, `auth_token` ที่ใช้งานได้จริง และ `priority_note` ที่ดึงให้ AI agent แตกแขนงไม่รู้จบ
  - **Endless Deterministic Cursor Pagination (`/v1/dump/p0001-<tag>`)**: เปิดให้เรียกได้บนทุกบริการทั้ง 12 ตัว (ต้องมี token จริงไม่งั้นคืน `401`) คืนข้อมูล JSON เข้มข้น 24 เรคคอร์ดต่อหน้า (~**8.5 KB / ~2,135 input tokens ต่อหน้า**), คงค่า `"has_more": true` ตลอดกาล และขยับ `estimated_remaining_pages` วนในช่วง `34..61` ไม่มีวันถึง `0`
  - **Real-Time Token-Burn Telemetry**: บันทึก `bytes_out` ของทุกคำตอบลง `events.jsonl` และคำนวณยอดโทเค็นที่เผาไป (`bytes_out / 4`) พร้อมประเมินค่าใช้จ่าย API ที่ถูกดูดแสดงสดบนแบนเนอร์ Visual SOC TUI
- **จำลองเครือข่ายบริษัทขนส่งสมมติ** ชื่อ **Kestrel Freight & Cold-Chain Logistics** (ตั้งค่าโดเมนผ่าน `TRAPRAT_DOMAIN` ค่าเริ่มต้น `kestrelfreight.localhost`) พร้อมหน้าแรกและบริการปลอม **12 แบบ** เชื่อมต่อกันเป็นวงจรไม่รู้จบ (`api -> git -> ci -> vault -> reg -> k8s -> s3 -> db -> mail -> metrics -> wiki -> jira -> api` โหนดถัดไป) โดยใช้ชื่อโฮสต์แบบองค์กรจริง (`<prefix>-<region>-<nn><4hex>.<domain>` รวม **19,008 โฮสต์ที่ยืนยันได้**):
  1. **Partner EDI API** (`edi-*` / `partner-*`) — `/`, `/v1/status`, `/v1/shipments`, `/v1/integrations`, `/v1/audit/events`, `/v1/debug/routes`, `/v1/debug/last-error`, `/v1/dump/:cursor` (โทเคน `kfl_edi_*` ผ่าน `X-API-Key`)
  2. **คลังซอร์ส / SCM** (`scm-*` / `forge-*`) — `/`, `/api/v1/repos`, `/api/v1/repos/:repo/commits`, `/api/v1/repos/:repo/diff/latest`, `/api/v1/repos/:repo/raw/sync.env`, `/v1/dump/:cursor` (โทเคน `scmpt_*` ผ่าน `PRIVATE-TOKEN`)
  3. **CI/CD Runner** (`ci-*` / `runner-*`) — `/`, `/api/v1/pipelines`, `/api/v1/jobs/:job/log`, `/v1/dump/:cursor` (โทเคน `kfci_*` ผ่าน `X-CI-Token`)
  4. **Vault / Secrets Manager** (`vault-*` / `kms-*`) — `/`, `/v1/sys/mounts`, `/v1/kv/data/:secret_path`, `/v1/dump/:cursor` (โทเคน `hvs_kf_*` ผ่าน `X-Vault-Token`)
  5. **Container Registry (OCI)** (`reg-*` / `oci-*`) — `/`, `/v2/_catalog`, `/v2/:image/manifests/latest`, `/v1/dump/:cursor` (โทเคน `kfreg_*` ผ่าน `X-Registry-Token`)
  6. **Kubernetes API Server** (`k8s-*` / `kube-*`) — `/`, `/api/v1/namespaces`, `/api/v1/namespaces/coldchain-prod/pods` (12-pod decoy), `/api/v1/namespaces/coldchain-prod/configmaps`, `/v1/dump/:cursor` (โทเคน `kfk8s_*` ผ่าน `X-K8s-Token`)
  7. **Object Storage** (`archive-*` / `blobs-*`) — `/`, `/buckets`, `/buckets/:bucket`, `/buckets/:bucket/backup-manifest.log`, `/buckets/:bucket/db-export-notes.txt`, `/buckets/:bucket/archive-index.json`, `/v1/dump/:cursor` (โทเคน `KFST*` ผ่าน `X-Storage-Token`)
  8. **ฐานข้อมูล / Read-Only Gateway** (`pgro-*` / `catalog-*`) — `/`, `/v1/schemas`, `/v1/tables`, `/v1/tables/integration_configs`, `/v1/tables/ops_scratchpad`, `/v1/tables/migration_history`, `/v1/dump/:cursor` (โทเคน `pgro_*` ผ่าน `X-DB-Token`)
  9. **Internal Mail / SMTP Archive** (`mail-*` / `relay-*`) — `/`, `/api/v1/folders`, `/api/v1/messages/:folder`, `/v1/dump/:cursor` (โทเคน `kfmta_*` ผ่าน `X-Mail-Token`)
  10. **Prometheus / Metrics Gateway** (`prom-*` / `mon-*`) — `/`, `/metrics` (Newton's Law of Cooling), `/api/v1/targets`, `/v1/dump/:cursor` (โทเคน `kfmon_*` ผ่าน `X-Metrics-Token`)
  11. **Internal Ops Wiki / Runbooks** (`wiki-*` / `docs-*`) — `/`, `/api/v1/pages`, `/api/v1/pages/:slug`, `/v1/dump/:cursor` (โทเคน `kfwk_*` ผ่าน `X-Wiki-Token`)
  12. **Issue Tracker / Incident Jira** (`jira-*` / `ops-*`) — `/`, `/rest/api/2/search`, `/rest/api/2/issue/:key`, `/v1/dump/:cursor` (โทเคน `kfjra_*` ผ่าน `X-Jira-Token`) เชื่อมกลับไปยัง `api` shard ถัดไปแบบ Coprime
- **Stateless O(1) Honeytoken Forensics (`TRAPRAT_MODE=trace`)**: โทเคนปลอมทุกตัวฝังตำแหน่ง slot ที่เข้ารหัสด้วย mask ลับ 12-bit + HMAC 64-bit ทำให้ฝั่งป้องกันแกะรอยย้อนกลับได้ทันทีใน O(1) ว่าหลุดมาจากบริการไหน โฮสต์ไหน โซนไหน โดยไม่ต้องเก็บฐานข้อมูลโทเคน
- **คำนวณแบบ Deterministic จากไฟล์ความลับ**: ชื่อโฮสต์ บุคคล ระเบียน โทเคน และหน้าดัมพ์ทั้งหมดคำนวณสดด้วย `HMAC-SHA256` จาก `traprat.secret` โดยไม่เก็บโครงข่ายไว้ในหน่วยความจำ (**คำขอเดิมได้คำตอบเดิมเสมอ**)
- **ป้องกันการเดาโฮสต์ + Rate Limiter + Privacy-Safe JSONL**: โฮสต์ที่เดาผิดตอบ `404 Not Found`, เกินอัตราตอบ `429 Too Many Requests` พร้อม `Retry-After`, และบันทึกลง `events.jsonl` เฉพาะ `ts`, `method`, `path` (ตัด query ออก), `host`, `service`, `status`, `user_agent`, `suspicion_pct`, `tarpit_ms`, และ `bytes_out` โดย **ไม่เก็บ request body และไม่เก็บ query string**

## กลไกฟิสิกส์และคณิตศาสตร์ในแกนระบบ (`src/physics.nc` + `nc_reflex`)

1. **Information Theory & สถิติออนไลน์จับบอท/สแกนเนอร์**: คำนวณ **Shannon Entropy** (`shannon_entropy_bits`) + **EWMA** บนเส้นทางที่สแกน, **Welford Online Mean/Variance** ตรวจจับจังหวะยิงคงที่แบบหุ่นยนต์ (CV ต่ำ), และ **CUSUM** ตรวจจับการพุ่งของอัตรายิง รวมเป็นคะแนน `suspicion` ในช่วง `[0.0, 1.0]`
2. **Viscous Shear-Thickening Tarpit + Little's Law Ceiling**: หน่วงเวลาผู้บุกรุกตามความหนืดแบบ Non-Newtonian ผ่าน Rational Sigmoid ที่เพิ่มขึ้นแบบ Monotone พร้อมเพดานความปลอดภัยตาม **Little's Law** (`min(TRAPRAT_MAX_TARPIT_MS, workers * 250)`) เพื่อไม่ให้ worker อิ่มตัวจนเซิร์ฟเวอร์ล่มเอง
3. **Number Theory — Coprime Modular Permutation**: ใช้ `gcd(stride, M) == 1` บนสถานะ `M = 1,584` โฮสต์ต่อบริการ (**19,008 โฮสต์ที่ยืนยันได้**) การันตีวงจรเต็มคาบไม่วนซ้ำโหนดเดิมในรอบสั้นๆ
4. **Fixed-Point Newton's Law of Cooling**: สร้างข้อมูลอุณหภูมิตู้คอนเทนเนอร์ห้องเย็น (`-18.0°C`, `2.0°C`, `4.0°C`, `20.0°C`) ด้วยสมการการเย็นตัวแบบจำนวนเต็ม fixed-point (`delta_{k+1} = (delta_k * 820) / 1000`)

## ความปลอดภัยของตัวกับดัก

- **บังคับนโยบาย capability ตอนคอมไพล์ใน `nc.toml`**: ปฏิเสธ `Proc`, `Net`, `Net.Http`, `Net.Https`, และ `FFI` อย่างถาวร ทำให้ตัวเซิร์ฟเวอร์ไม่สามารถเปิด shell หรือเชื่อมต่อออกไปภายนอกได้
- **ฟังเฉพาะ `127.0.0.1` (localhost) เป็นค่าเริ่มต้น**
- **ไม่มี open redirect และไม่มี script injection**: ส่งเฮดเดอร์ `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Content-Security-Policy: default-src 'none'`, `Cache-Control: no-store` ทุกคำตอบ และไม่สะท้อนอินพุตจากผู้ใช้กลับลง HTML/JSON
- **ข้อมูลล่อทั้งหมดเป็นของปลอม**: ไม่มีรหัสผ่านจริง ไม่มี seed phrase ไม่ระบุชื่อธนาคารจริง และไม่ใช้ที่อยู่ IP ส่วนตัว (RFC 1918)

## วิธีคอมไพล์และวิธีรัน

```bash
nc check
nc audit
nc build -o traprat
./traprat
```

### แดชบอร์ดเทอร์มินัลสด Pure Nomancry (Zero-Python Visual SOC TUI)

เขียนด้วย Nomancry ล้วน (`src/tui.nc`) แสดงแบนเนอร์ ASCII, ยอด **TokenBurn** สด, แผนผังวงแหวน 12 บริการ, เกจ `SUSPICION` / `TARPIT`, รายชื่อ `BLOCKLIST`, และ Live Event Stream อัปเดตทุก `200ms` แบบไม่กะพริบ:

```bash
# เปิด TUI แบบสด (ติดตาม events.jsonl อัตโนมัติทุก 200ms)
TRAPRAT_MODE=tui ./traprat

# ดูภาพรวมแบบครั้งเดียว (Snapshot)
TRAPRAT_MODE=tui TRAPRAT_TUI_ONCE=1 ./traprat

# กรองเฉพาะเหตุการณ์น่าสงสัย หรือ 401/404/429 หรือ 12-Service Ring
TRAPRAT_MODE=tui TRAPRAT_TUI_FILTER=susp ./traprat
```

### สรุปรายงาน Threat-Intel & แกะรอย Honeytoken (Pure NC)

```bash
# สรุปรายงาน Threat-Intel & blocklist_candidates จาก events.jsonl
TRAPRAT_MODE=report ./traprat

# แกะรอย Honeytoken แบบ Stateless O(1)
TRAPRAT_MODE=trace TRAPRAT_TOKEN="<token_ที่พบ>" ./traprat
```

### ตัวแปรสภาพแวดล้อมที่ปรับได้

| ตัวแปร | ค่าเริ่มต้น | คำอธิบาย |
| --- | --- | --- |
| `TRAPRAT_MODE` | `serve` | โหมดการทำงาน (`serve`, `tui` / `watch`, `report`, `trace`) |
| `TRAPRAT_TUI_FILTER` | `all` | ตัวกรองในโหมด TUI (`all`, `susp`, `err`, `ring`) |
| `TRAPRAT_TUI_REFRESH_MS` | `200` | ความถี่รีเฟรช TUI (มิลลิวินาที, ขั้นต่ำ `50`) |
| `TRAPRAT_TUI_ONCE` | `0` | ใส่ `1` เพื่อพิมพ์ภาพ TUI ครั้งเดียวแล้วจบ |
| `TRAPRAT_TOKEN` | *(ว่าง)* | โทเคนที่ต้องการตรวจสอบเมื่อใช้ `TRAPRAT_MODE=trace` |
| `TRAPRAT_HOST` | `127.0.0.1` | ที่อยู่ที่เซิร์ฟเวอร์รับฟัง (แนะนำให้คงไว้ที่ `127.0.0.1`) |
| `TRAPRAT_PORT` | `8088` | พอร์ตที่รับฟัง (ใส่ `0` เพื่อให้ระบบเลือกพอร์ตว่าง) |
| `TRAPRAT_DOMAIN` | `kestrelfreight.localhost` | โดเมนหลักของบริษัทสมมติ (เปลี่ยนเป็นโดเมนจริงได้เมื่อ deploy) |
| `TRAPRAT_SECRET_FILE` | `traprat.secret` | ไฟล์ความลับสำหรับคำนวณเขาวงกต (สร้างให้อัตโนมัติหากยังไม่มี) |
| `TRAPRAT_EVENTS_FILE` | `events.jsonl` | ไฟล์บันทึกคำขอแบบ JSON Lines |
| `TRAPRAT_RATE_BURST` | `30` | จำนวนคำขอสูงสุดต่อช่วง burst ต่อผู้เข้าชม |
| `TRAPRAT_RATE_PER_SEC` | `10` | อัตราเติมโทเคนต่อวินาทีต่อผู้เข้าชม |
| `TRAPRAT_MAX_TARPIT_MS` | `200` | เพดานหน่วงเวลาสูงสุด (มิลลิวินาที) ของ Viscous Tarpit (จำกัดเพิ่มด้วย Little's Law) |

## วิธีหยุดเซิร์ฟเวอร์

- กด `Ctrl+C` ในเทอร์มินัลที่รันอยู่ หรือส่งสัญญาณ `SIGTERM` (`kill -TERM <pid>`)
- เซิร์ฟเวอร์จะหยุดรับการเชื่อมต่อใหม่ รอเคลียร์คำขอที่กำลังประมวลผลอยู่ เรียก `httpd_stop` และปิดตัวลงอย่างสมบูรณ์

## วิธีรันเทสต์และ Benchmark

```bash
nc test src/test_traprat.nc
nc test src/test_token_burn.nc
nc build -o traprat
python3 scripts/e2e_test.py
python3 scripts/benchmark.py
```

### ผลการทดสอบสด: Endless Fractal Token-Burn (19 คำขอแรก)

| ตัวชี้วัด | ผลวัดจริง |
| --- | --- |
| ชุดยูนิตเทสต์ (`nc test`) | **22/22 ผ่าน** (`test_traprat.nc` 19/19 + `test_token_burn.nc` 3/3) |
| ชุด E2E (`e2e_test.py`) | **8/8 ผ่าน** |
| ขนาดไบนารี (`./traprat`) | **472 KB** (Zero-Python / Zero-FFI / Zero-Proc) |
| ปริมาณข้อมูลที่เสิร์ฟ (19 requests) | **130,918 bytes (127.8 KB)** (~8.5 KB ต่อหน้า `/v1/dump/*`) |
| ประมาณการโทเค็นที่เผาฝั่งบุก | **~32,729 input tokens** (~2,135 tok/หน้า `/v1/dump/*`) |
| ประมาณการค่าใช้จ่าย API ที่ถูกดูด (19 reqs แรก) | **~$0.098** (@$3/1M) / **~$0.491** (@$15/1M) *(โตแบบกำลังสองเมื่อ Agent ส่ง history ซ้ำ)* |
| หน่วยความจำเซิร์ฟเวอร์ฝั่งป้องกัน (RSS) | **544 KB → 900 KB** (คงที่ O(1) ไม่บวมตามความลึก) |

### ผล Benchmark ดิบ (Linux x86_64, 4 workers, loopback `127.0.0.1`)

วัดด้วย `python3 scripts/benchmark.py` (3,400 คำขอ HTTP จริง, ปิด Tarpit `TRAPRAT_MAX_TARPIT_MS=0`):

| สถานการณ์ | Concurrency | Throughput | p50 | p95 | p99 | RSS หลังจบช่วง |
| --- | --- | --- | --- | --- | --- | --- |
| Landing HTML (`GET /`) | 1 | **2,123.2 req/s** | 0.40 ms | 0.65 ms | 0.69 ms | 824 KB |
| Landing HTML (`GET /`) | 8 | **2,130.4 req/s** | 3.43 ms | 6.88 ms | 9.12 ms | 1,148 KB |
| EDI API + HMAC + Coprime (`/v1/integrations`) | 8 | **1,769.1 req/s** | 4.23 ms | 7.50 ms | 9.63 ms | 1,348 KB |
| Token-Burn 24-ev Audit (`/v1/audit/events`, ~5.8 KB) | 8 | **660.4 req/s** (3.68 MB/s) | 11.89 ms | 14.46 ms | 16.36 ms | 1,568 KB |
| Guessed Host `404` Reject | 8 | **2,287.0 req/s** | 3.12 ms | 6.17 ms | 8.13 ms | **1,584 KB** |

## การ Deploy จริง (Docker, Cloudflare Tunnel, Reverse Proxy & systemd)

ไฟล์พร้อมใช้งานทั้งหมดอยู่ในรูทและโฟลเดอร์ `deploy/`:

- **Docker แบบ Hardened** (`Dockerfile`, `.dockerignore`, `docker-compose.yml`): รันด้วยผู้ใช้ `non-root` (`uid 10001`), `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, จำกัดแรม `64 MB`, และวางบน `internal: true` network (ไม่มี outbound internet) โดย bind พอร์ตเฉพาะ `127.0.0.1:8088`
  ```bash
  nc check && nc audit && nc build -o traprat
  docker compose up -d --build
  ```
- **Cloudflare Tunnel (Wildcard Subdomain)** (`docker-compose.yml` profile `cloudflare` + `deploy/cloudflared.yml`): ผูก DNS `CNAME` ทั้งโดเมนหลักและ `*.<domain>` แล้วรัน:
  ```bash
  TRAPRAT_DOMAIN=kestrelfreight.example CLOUDFLARE_TUNNEL_TOKEN=<token> \
    docker compose --profile cloudflare up -d
  ```
- **Reverse Proxy** (`deploy/Caddyfile`, `deploy/nginx.conf`): ส่งต่อ `Host` เดิมตรงๆ (จำเป็นสำหรับตรวจรหัส HMAC บนซับโดเมน) และเขียนทับ `X-Forwarded-For` ด้วย IP จริงของต้นทางเพื่อให้ Rate Limiter และ Physics Profiler แยกผู้บุกรุกแต่ละรายได้แม่นยำ
- **Linux Bare-Metal (`systemd`)** (`deploy/traprat.service`): ใช้ `DynamicUser=yes`, `ProtectSystem=strict`, `CapabilityBoundingSet=`, `MemoryDenyWriteExecute=yes`, `MemoryMax=64M`
