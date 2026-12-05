# Swap Assistant v1.33.0 — Breakdown Report

**Scope:** structured breakdown of the whole reverse engineering of the Swap Assistant / Haitai swap-battery system (BLE battery protocol, app code, server-side protocol). Standalone work — not related to any other app.
**Sniffing exclusion:** this report contains NO sniffing session data — no log filenames, timestamps, or per-session values. The sniffing records live separately in `LOG-SNIFFING-RECORDS.md` (referenced, not reproduced).
**Inputs:** `Swap_Assistant_P_com.hinergi.swap.op_V_v1.33.0_20_ehua.apk` (package `com.hinergi.swap.op`, v1.33.0, versionCode 58, 14.8 MB, Play split base APK), decompiled with jadx 1.5.2 into `jadx-out/` (11,494 files); BLE clone `btdump/btd07304512szht250825373/`; nRF Connect sniffing records (separate doc).
**Method:** reverse-engineer skill methodology — behavior-first, targeted static analysis, Dalvik bytecode verification where a decode matters (jadx inverts conditions in the battery parser), confirmed vs likely vs guess labels throughout.
**Status labels:** **confirmed** = seen in a log, in bytecode, or in the APK; **likely** = follows from code + consistent values; **guess** = speculative; **unknown** = no evidence.

---

## 1. Overview / scope / inputs

| Area | What was done | Where it is documented |
|---|---|---|
| Battery BLE protocol (0x8900) | GATT table, per-characteristic byte layouts, commands, auth, app read sequence | `BATTERY-BLE-PROTOCOL.md` §2–§3, §5; §2 below |
| Battery switch | 8910 commands incl. discharge MOS / power switch | Protocol §3.9; §2.3 below |
| UART (6e400001) | Proven unused by the app; no hidden path | Protocol §4 + §11.3; §2.4 below |
| App code | Parser, BLE manager, debug screens, interesting code (29 items across both passes) | Findings §3 + §5.3; §4 below |
| Server-side protocol | Full Retrofit surface: 20 services, 131 methods, 128 paths; auth; envelope; swap state machine | Findings §4 + §5.4–§5.5; §3 below |
| Cabinet protocol | Server-side only; endpoint map, door states, order state machines | Protocol §8 + §11.4; Findings §5.4; §3.3 below |
| Working code | Kotlin parser + Android BLE client sketch + Python mirror + tests | `code/`; §4 below |
| Sniffing records | Separate document (excluded here) | `LOG-SNIFFING-RECORDS.md` |

**Top findings at a glance:** battery switch found (8910, 3 bytes); BLE auth is 17×`0xFF` with no secret; all app writes are write-type 2 with response (corrected in the deep pass); UART truly dead in the app; server auth is Sa-Token with unsalted MD5 credential, no refresh, no pinning, no signing, no websocket/MQTT; cabinets are server-side only; no anti-tamper/root detection anywhere; the APK is a Play split base APK with no native libs in the file.

---

## 2. BLE protocol breakdown

### 2.1 Device identity

| Item | Value | Confidence | Evidence |
|---|---|---|---|
| Advertised name | `BTD07304512` + 12-char serial | confirmed | Advertisement decode; GATT Device Name read |
| Model | `BR1601A` (0x2A24) | confirmed | Device Info read |
| Firmware | `Ver1.0.0_250221` (0x2A28) | confirmed | Device Info read |
| MAC | Rotates; tail `0E:34:34` constant — identify by name, not MAC | confirmed | Three addresses seen, same tail |
| Manufacturer data | Company ID 0x1DA0, payload `02 0E 34 34` (bytes 1–3 = MAC tail) | confirmed | Advertisement decode |
| Company ID 0x1DA0 | NOT a SIG-assigned ID (absent from the 4,076-entry SIG list mirror) — vendor-private | confirmed | SIG list mirror fetch (deep pass) |
| BLE chip/module | Unknown (Nordic vs Telink vs Realtek vs other) — not determinable from the APK | unknown | No chip string anywhere; UART UUID is not evidence of a Nordic chip |
| BR1601A documentation | No public trace found | unknown | Web search; LiBat BMS1601 is a different product |

### 2.2 Services and characteristics

| Service | Characteristic | Properties | What it is | Confidence |
|---|---|---|---|---|
| Generic Access 0x1800 | 2A00 Device Name | R | Name (GATT read truncates to 20 bytes at default MTU) | confirmed |
| Generic Access 0x1800 | 2A01 Appearance | R | `00-00` Unknown | confirmed |
| Device Info 0x180A | 2A23 System ID | R | Current MAC | confirmed |
| Device Info 0x180A | 2A24 Model | R | `BR1601A` | confirmed |
| Device Info 0x180A | 2A28 Firmware | R | `Ver1.0.0_250221` | confirmed |
| Nordic UART 6e400001 | 6e400002 RX | W, WNR | Present, never used by the app | confirmed |
| Nordic UART 6e400001 | 6e400003 TX | N | Present, never used by the app | confirmed |
| Custom 0x8900 | 8901 auth / notify | N, W | Handshake channel | confirmed |
| Custom 0x8900 | 8902 pack status | R | 20-byte pack status | confirmed |
| Custom 0x8900 | 8903 cells 1–10 | R | 10× u16 BE mV | confirmed |
| Custom 0x8900 | 8904 cells 11–20 | R | 10× u16 BE mV | confirmed |
| Custom 0x8900 | 8905 fault register A | N, R | 8 bytes, bitfield | confirmed (bits: app decoding; never live-observed) |
| Custom 0x8900 | 8906 fault register B | N, R | 7 bytes, bitfield | confirmed (bits: app decoding; never live-observed) |
| Custom 0x8900 | 8907 cells 21–30 | R | 10× u16 BE mV, all `0xFFFF` (empty) | confirmed |
| Custom 0x8900 | 8908 unknown | R | 5 bytes, never read by the app | confirmed (unknown) |
| Custom 0x8900 | 8910 command channel | N, W | 3-byte commands | confirmed |
| — | 8909 | — | Does not exist on the device; UUID built and discarded in code | confirmed |

All multi-byte integers in 0x8902/0x8903/0x8904/0x8907 are **big-endian** (confirmed by `ByteBuffer.order(BIG_ENDIAN)` in the parser and by the cell-sum cross-check against pack voltage).

### 2.3 Per-characteristic breakdown

**8902 — pack status (20 bytes, read).** Layout: [0] state enum (0 Moving, 1 Static, 2 Storage, 3 NormalSleep, 4 DeepSleep); [1:3] pack voltage u16 BE /100 → V; [3:5] pack current i16 BE /100 → A (sign convention unresolved — negative = charging is **likely**, circumstantial); [5] SOC %; [6] SOH % (reads 0 — **likely** "not reported"); [7] speed km/h; [8] unknown (never read, always 0); [9] MOS temp °C; [10]/[11] temp extremes (app displays byte 11 as max, byte 10 as min — **confirmed** as app behaviour; firmware truth unconfirmed); [12] unknown (never read, always 0); [13] cell count (20); [14] BMS status code 0–10 (0 Normal … 10 Balancing); [15] fault flag (==1 → fault, **bytecode**); [16:19] **unknown** (never read; no code path, DTO field, or arithmetic in the APK produces or consumes them).

**8903 / 8904 — cells 1–10 / 11–20 (20 bytes each, read).** 10× u16 BE mV; `0xFFFF` = absent cell. The 20-cell sums match pack voltage within a few mV (strong cross-check). Min/max/spread: app computes min/max correctly but stores the spread as `min − max` (≤ 0), so the debug screen's "> 100 mV" warning can never fire (**confirmed [bytecode]** — app bug, not reproduced in the parser).

**8907 — cells 21–30 (20 bytes, read).** All `0xFFFF`; contributes zero cells on this 20-cell pack. **Likely** the slot for cells 21–30 on larger packs.

**8905 / 8906 — fault registers (8 / 7 bytes, read + notify).** Read only when the 8902 fault flag is set (**bytecode**; jadx inverts this condition). 19 fault codes, bit meanings **confirmed as the app's decoding** (never live-observed): 8905 byte 1 bits 2–7 (charge over-current, discharge over-current, short circuit, charge high temp, discharge high temp, charge low temp), byte 2 bits 0–3 (discharge low temp, charge MOS bad, discharge MOS bad, internal comm error); 8906 byte 5 bits 0–7 (cell diff large, total over-voltage, total under-voltage, ultra high temp, MOS high temp, env low temp, env high temp, cell fail), byte 6 bit 3 (battery lost). Bytes 8905[0]/8906[0] never read. **BLE faults are never sent to the server and never translated into server alarm codes** — separate vocabularies.

**8908 — unknown (5 bytes, read).** Never read by the app; UUID built and discarded in `of3` static init (**bytecode**); no parser touches a 5-byte value; no UI displays it; no cycle-count/capacity/odometer/SOH field exists in any cloud DTO. Cycle-count hypothesis now **weaker** (no corroboration anywhere). **Unknown.**

**8901 — auth / notification channel (notify + write).** Handshake: enable notifications on 8901 (own 5 s timeout) → wait 500 ms → write 17 × `0xFF` (write-type 2) → wait up to 5 s for the first 8901 notification. Success = **any non-empty response whose first byte is `0x00`** (nothing else checked — **bytecode**). No secret, no challenge, no crypto. On failure: no retry, no automatic disconnect — connection state becomes Error, user must reconnect manually. Collector starts before notifications are enabled (stale-notification race).

**8910 — command channel (notify + write).** All commands are 3-byte writes **with response (write-type 2, `ff0` bytecode — deep-pass correction)**; only accepted after a successful handshake.

### 2.4 Commands

| Command | Bytes (on / off) | UI entry | Confidence |
|---|---|---|---|
| Sleep | `10 01 0A` (fixed, no on/off) | No caller found in the decompile | confirmed (existence); use unknown |
| Charge MOS | `11 01 0B` / `11 01 0A` | `m80.java` toggle | confirmed |
| **Discharge MOS / Power switch — the battery switch** | `12 01 0B` / `12 01 0A` | `n80.java` / `o80.java` toggles | confirmed |
| Buzzer | `13 01 0B` / `13 01 0A` | `l80.java` toggle | confirmed |

Quirk: Power Switch and Discharge MOS send byte-identical commands (**bytecode**). Either the firmware aliases them or the app has a copy-paste bug — a live capture toggling each would settle it. Command IDs `0x10`–`0x13`, second byte always `0x01`, third byte `0x0A`/`0x0B` (off/on — an enum, not a boolean).

### 2.5 App read sequence (standalone)

1. Scan — unfiltered, `SCAN_MODE_LOW_LATENCY`; connect path matches by **exact advertised-name equality**.
2. Connect by MAC — `connectGatt(TRANSPORT_LE)`, then `discoverServices()`.
3. Handshake (`cg3`): enable notifications on 8901 → 500 ms → 17×`0xFF` → up to 5 s for a reply starting `0x00`.
4. Poll loop (`qf3`, ~1 s): read 8902 → 8903 → 8904 → 8907 → build state → **if fault flag set, also read 8905 → 8906** → emit state object (`aa0`).
5. Commands — only after handshake: 3 bytes to 8910, write-type 2.
6. Notifications — the app subscribes only to 8901. It does not read 8908 at all.

### 2.6 UART verdict

Present on the device, **never used by the app (confirmed)**. No `6e40`/`nordic`/`uart` string in either DEX; no UART UUID constant; no Fardriver-style frame anywhere; only one UUID factory (`of3.a`), called only with `"8900"`–`"8910"`; no `DexClassLoader` in app code; no `System.load`/`loadLibrary` in app code; no classic-Bluetooth back door. Native libs: **none in this APK file** — it is a Play split base APK; the only two native libs the DEX can load are `androidx.graphics.path` (Compose) and `scannative` (HMS ScanKit OpenCV, QR/barcode only). **Still unknown:** whether the battery firmware's UART does anything — only a live probe (write 6e400002, watch 6e400003) settles that.

---

## 3. Server-side protocol breakdown

### 3.1 Transport and stack

| Item | Finding | Confidence |
|---|---|---|
| Base URLs (only two, hardcoded) | `https://s-swap-manage-api.hinergi.com/` (main) and `https://s-ebike-manage-api.hiswapgo.com/ebmanage/` (ebike) | confirmed |
| Retrofit instances | Two, sharing one OkHttpClient, one Moshi (with `BigDecimalAdapter`), and — quirk — one mutable `Retrofit.Builder` singleton | confirmed [bytecode] |
| Services on ebike host | Only `jb6` (rental/shop); everything else on the main host | confirmed |
| Interceptors | One application interceptor (`fv0(3)`); `PersistentCookieJar` (SharedPrefs-backed) | confirmed |
| Timeouts | None set — OkHttp defaults (10 s connect/read/write) | confirmed |
| Certificate pinning | None; network security config is debug-overrides only (user CAs trusted in debuggable builds) | confirmed |
| Websocket / MQTT / SSE | **None** — 0 hits for mqtt/paho/wss/stomp/EventSource/socket.io; `websocket` hits are all library internals | confirmed absence |
| Request signing / encryption | None; no HMAC, signature header, timestamp/nonce, body encryption | confirmed absence |
| Response envelope | Every endpoint returns `{code, msg, data}`; Moshi adapter `fr3` unwraps for `Result<T>`: 200 → data, 201/202 → `fu7` (forces logout), other → `ek0`; HTTP status never inspected | confirmed |
| Retry / offline | No app-level retry, no offline queue; only OkHttp's built-in retry | confirmed |
| Pagination | `page` + `limit` in, `records` + `total` out (inconsistent — some DTOs add `current`/`size`); `HomeCabinetListReq` is geo-paged | confirmed |

### 3.2 Auth flow

| Step | Detail | Confidence |
|---|---|---|
| SMS code | `GET manage/user/loginCode/{phone}` → `String` | confirmed |
| Login | `POST manage/account/login`, `LoginReq{areaCode, email=null, phone, pwd, merchantCode, type=4}` | confirmed |
| Credential | Hashed client-side with **plain unsalted MD5 hex** — the only `MessageDigest` use in app code | confirmed |
| `$pwd` meaning | Password or SMS code — could not be settled (only one credential field is sent) | unknown |
| Token | `satoken: <token>` header (bare, no `Bearer ` prefix), `Accept-Language` from device locale, `cityId` header when set, `Content-Type: application/json` only on POST | confirmed |
| Token storage | Plain `SharedPreferences` string (`pref_key_token`); `appAuth` map and `cityList` as JSON; `cityId` = first city in `cityList` | confirmed |
| Refresh | **None** — no refresh endpoint, no refresh logic; expiry (app codes 201/202) forces re-login | confirmed |
| Session restore | Stored token simply reused; no validate-token call | confirmed |
| Logout | `POST manage/account/logout` → clears token/name/phone/appAuth/city list, state → INVALID | confirmed |

### 3.3 API services (20 interfaces, 131 methods, 128 distinct paths)

| Service | File | Methods | What it covers |
|---|---|---|---|
| AccountService | `com/haitai/swapop/data/source/remote/api/AccountService.java` | 2 | Login, logout |
| CabinetService | `…/api/CabinetService.java` | 21 | Cabinets, flow orders, sign orders, camera, device control |
| OpService | `…/api/OpService.java` | 19 | Battery bind/unbind/exchange, cabinet on/off-shelf, personal assets |
| cb0 (battery) | `defpackage/cb0.java` | 8 | Battery list/detail/logs/alarms, remote control (restart/setMos/setBuzzer) |
| yd2 (motorcycle + control) | `defpackage/yd2.java` | 4 | Motorcycle list/detail, remote start/lock |
| m57 (station) | `defpackage/m57.java` | 4 | Swap stations, station batteries, swap agents, station save |
| y01 (charging pile) | `defpackage/y01.java` | 4 | Charging piles, on/off-shelf |
| OutletService (site) | `…/api/OutletService.java` | 11 | Sites/outlets, site cabinets, start/suspend operation |
| gy (asset + flow orders) | `defpackage/gy.java` | 20 | Assets, warehouses, generic flow orders |
| i48 (user↔motorcycle) | `defpackage/i48.java` | 4 | Rider↔bike list/bind/unbind/add |
| t48 (user admin) | `defpackage/t48.java` | 9 | SMS login code, replace phone, deposits, packages, late fees |
| rl1 (coupons) | `defpackage/rl1.java` | 4 | Coupon records, send, expire |
| c55 (reward withdrawal) | `defpackage/c55.java` | 5 | Motorcycle reward list/apply/countdown/card/withdraw |
| g93 (groups) | `defpackage/g93.java` | 2 | Join group, group options |
| k85 (product order) | `defpackage/k85.java` | 1 | Product order add |
| OpenCityService | `…/api/OpenCityService.java` | 1 | Open-city list |
| pc7 (motorcycle-apply) | `defpackage/pc7.java` | 4 | Survey form, apply URL, invitees, survey submit |
| yf7 (swap/rent records) | `defpackage/yf7.java` | 2 | Rent/swap record list (2 overloads) |
| vq2 (file upload) | `defpackage/vq2.java` | 1 | Multipart upload (only multipart endpoint) |
| jb6 (rental/shop, ebike host) | `defpackage/jb6.java` | 4 | Rental stores, op bind, rental review list/review |

Full endpoint tables with DTO fields: `BATTERY-FINDINGS-REPORT.md` §5.5.

### 3.4 Swap state machine (inferred sequence, no live trace)

1. Operator opens a cabinet: `GET manage/cabinet/detail/{sn}` → `CabinetDto` with `doorList[]`.
2. Operator triggers a swap for one door: `POST manage/cabinet/control/set/swap` (`CabinetSwapOpReq{id, doorId, plat, type, des}`) → server opens the slot → phone polls `cabinet/detail` again. **Which `type`/`plat` values the swap screen sends was not found** (caller untraceable; `type` is a free `String`).
3. `POST manage/cabinet/control/open/all` (`{id, longitude, latitude, plat, des}`) opens every door — sends the operator's GPS coordinates (proximity check, inferred).
4. Generic device commands: `POST manage/cabinet/control/set/base` with known codes `OPEN="04"`, `DISABLE="06"`, `ENABLE="07"`, `RESTART="200"`, `SET_THRESHOLD="201"`, `SET_VOLUME="202"`.

**Door states (confirmed from UI code):** `boxStatus` 0=idle, 1=recharging, 2=recharged (chips only if `disabledStatus==1`), 5=abnormal; `doorStatus` 0=closed, **anything else including `null` = open** (null trap); `disabledStatus` 0=cabin disabled, 1=enabled; `exchangeable` >0 = exchangeable (only when `batterySn` non-empty); `batteryOnline` 1=online, 2=offline.

**Cabinet logistics — two parallel order systems:** (A) `CabinetFlowOrder` (cabinet transfer): create → outbound → inbound → detail/list → cancel; `status` is a server int, no client enum. (B) `CabinetSignOrder` (delivery sign-off): list → detail → sign or `shortageSign`; **client enums confirmed:** order `PENDING=1`, `SIGNING=2`, `SIGNED=3`, `SHORTAGE=4`, `CANCELLED=5`; per-cabinet detail `PENDING=1`, `SIGNED=2`, `SHORTAGE=3`. (C) Generic asset `FlowOrder` (warehouse movement): deploy → outBound → stockIn → sign → transfer / reportException; `FlowTicketStatus`: `PENDING=1`, `SIGNING=2`, `SIGNED=3`, `ABNORMAL=4`.

**Battery lifecycle (server):** bind/unbind → exchange (server-side swap record; as-decompiled quirk — `newSn == sn` as decompiled, flag not certain) → remote control (`restart`/`setMos`/`setBuzzer`, `{plat, sn, type}` — meanings undefined in the APK) → `usedSet` → life/faults/logs/alarms → swap history (`/manage/rentRecord/list`). **Cabinet lifecycle:** onshelf/offshelf → camera bind/unbind/bound → site save → cabinet add/remove → cabinet status → start/suspend operation. Station save encodes booleans as **1/2, not 0/1**, and joins URL lists with commas (bytecode-only conventions).

**Thresholds / validation / timers:** the only numeric threshold in app code is the cabinet low-battery `threshold` (editable via `SET_THRESHOLD="201"`). No client-side validation rules for phone/SMS/swap inputs. No SMS-resend countdown (only the reward `withdrawCountdown` endpoint). No periodic sync timer for server data (the ~1 s loop is BLE-only).

---

## 4. Code breakdown

| File | What it implements | Verified | Status |
|---|---|---|---|
| `code/BatteryProtocol.kt` (293 lines) | Pure, dependency-free Kotlin parser: UUIDs, auth payload + check, 8902 pack status, 8903/8904/8907 cells + stats, 8905/8906 fault decode (19 codes), 8910 command builders, temp-extreme helpers following the app's display convention. Correct spread `max − min`; voltage-extreme swap bug NOT reproduced. | Logic mirrors the executed Python twin 1:1 | **Not compiled/run here** — no Kotlin toolchain in this VM |
| `code/battery_protocol.py` (133 lines) | Executable mirror of the Kotlin parser (same logic, same constants). | **Executed: 63/63 tests pass** (see below) | Verified |
| `code/test_battery_protocol.py` (133+ lines) | Tests on the exact sniffing-record bytes plus synthetic fault/auth vectors from the APK: pack status, cells + sums, fault decode (incl. all-19-bits synthetic), auth shape (1-byte `[0x00]` passes, long reply passes, empty/`0x01` fail), temp-extreme display convention, all 8910 commands. | **Run: 63 passed, 0 failed** | Verified |
| `code/SwapBatteryBleClient.kt` (380 lines) | Android BLE client sketch: exact-name scan, `TRANSPORT_LE` connect, 8901 handshake (500 ms wait, 5 s timeout, notifications not indications), ~1 s poll loop (8902→8903→8904→8907, +8905/8906 only on fault), 8910 writes (write-type 2, **corrected** from `WRITE_TYPE_NO_RESPONSE`), serialized GATT queue. | Never run on a device; needs an Android app shell | **Sketch** |
| `code/README.md` | Run instructions, client usage, safety warning, deep-pass corrections, executed-vs-sketch status | — | Current |

**Safety:** the switch commands cut battery output (`12 01 0A` = discharge off) — only run against your own battery, with the bike safe.

---

## 5. Findings breakdown

Severity/interest is the reviewer's judgement; status is the evidence level.

| # | Finding | Severity / interest | Evidence | Status |
|---|---|---|---|---|
| 1 | Battery switch found: 8910, Discharge MOS / Power Switch `12 01 0B`/`0A` | High — the core ask | `fg3.c`, `n80`/`o80` toggles; bytecode | confirmed |
| 2 | BLE auth is 17×`0xFF`, no secret/challenge/crypto; any reply starting `0x00` passes | High — weakest link | `of3.j`, `cg3` bytecode | confirmed |
| 3 | All app writes are write-type 2 (with response), not write-without-response | Medium — protocol correctness | `ff0` bytecode | confirmed (deep-pass correction) |
| 4 | Cell-spread sign bug: stored `min − max`, "> 100 mV" warning can never fire | Medium — app bug | `qf3.v` bytecode | confirmed |
| 5 | Voltage extremes swapped on the debug screen (min shown as max) | Medium — app bug | `aa0.a` mask + `p70` bytecode | confirmed (deep pass) |
| 6 | Temp extremes: app shows byte 11 as max, byte 10 as min | Low — display convention | `qf3.v` + `p70` bytecode | confirmed (app behaviour); firmware truth unknown |
| 7 | Power Switch ≡ Discharge MOS, byte-identical commands | Medium — alias or copy-paste bug | `Lfg3;->c` bytecode | confirmed (bytes); meaning unknown |
| 8 | UART present but never used; no hidden UART path; no native libs in the base APK | High — settles the Fardriver question | DEX strings, call-site audit, zip listing | confirmed (app side); firmware liveness unknown |
| 9 | Company ID 0x1DA0 is not SIG-assigned | Low — vendor-private format | SIG list mirror | confirmed |
| 10 | BR1601A / BLE chip identity unknown; no public trace | Low | Web search + APK search | unknown |
| 11 | Server auth: Sa-Token header, unsalted MD5 credential, no refresh, no pinning, no signing, no WS/MQTT | High — server security posture | `fv0`, `xa4`, `xo1` bytecode | confirmed |
| 12 | Every response is `{code, msg, data}`; 201/202 force logout | Medium — protocol shape | `fr3`/`qr` bytecode | confirmed |
| 13 | Cabinet protocol is server-side only; full endpoint map + door states + order enums | High — the cabinet ask | CabinetService, `om0`, enums | confirmed (endpoints); swap `type`/`plat` unknown |
| 14 | No anti-tamper / root / debugger / emulator detection anywhere | High — integrity posture | String + code audit, both passes | confirmed |
| 15 | Play split base APK; only one exported activity; zero deep links; no BuildConfig; no feature flags | Medium — app shape | Manifest (androguard), jadx | confirmed |
| 16 | Hidden debug battery screens ship in the release build (typed routes, entry untraced) | Medium — interesting | `m70`/`o70`/`zw`, `p70`/`qn6` | confirmed (destinations); entry unknown |
| 17 | 0x8909 UUID defined and discarded; 8908 exists but never read | Low — dead code / hidden data | `of3` static init bytecode | confirmed |
| 18 | Two Google API keys embedded (values withheld); AMap key empty; 3 Huawei BKS keystores in assets | Medium — hygiene | DEX strings, manifest, assets | confirmed (presence only) |
| 19 | AMap + Google Maps + Huawei Network Kit in one app; survey JSON asset (rental onboarding) | Low — app scope | Manifest, assets | confirmed |
| 20 | Exchange map as-decompiled sends `newSn == sn` | Medium — possible app bug | `r96.n` Dalvik dump | likely (decompile); needs live capture |
| 21 | Station save encodes booleans as 1/2; URL lists joined with commas | Low — server conventions | `l57.c` bytecode | confirmed |
| 22 | Door `doorStatus == null` renders as "doors open" | Low — UI null trap | `om0.java` | confirmed |
| 23 | jadx inverts two conditions in the battery parser (fault flag, fault-register gating) | Medium — tooling lesson | Dalvik bytecode vs jadx2 | confirmed |
| 24 | Sleep command exists but has no caller | Low — dead code | `fg3.c`, no callers found | confirmed |
| 25 | No Firebase/Crashlytics/Sentry analytics SDK; Huawei HiAnalytics + datatransport plumbing present | Low | String audit | confirmed |
| 26 | Motorcycle remote start/lock endpoints (`manage/control/start`, `manage/control/lock`) | Medium — threat model | `yd2`, `ee2` | confirmed (endpoints); int values untraced |
| 27 | BLE logging funnels into a tree array that starts empty (likely a no-op in release) | Low | `g47`/`as7` | likely |
| 28 | Scan matches by exact name equality only | Low — connect behaviour | `ve0.java` | confirmed |
| 29 | `.ms` assets are HMS ScanKit ML models, not firmware | Low — clears a confusion | Magic `MSL2`, `n1.java` | confirmed |

---

## 6. Unknowns breakdown

| # | Open question | What would resolve it | Priority |
|---|---|---|---|
| 1 | 8908 byte 0 (what is it?) | Read 8908 on batteries with known cycle counts (operator system); same battery before/after N full cycles; after a charge session | High |
| 2 | 8902 bytes 16–19 | Repeated 8902 reads on one battery across idle / charging / discharging / post-charge; cross-battery comparison vs operator cycle/total-Ah figures | High |
| 3 | Current sign (negative = charging?) | 8902 during known charging (SOC rising) and known discharging (SOC falling) | High |
| 4 | SOH (byte 6 = 0) | Any battery with 8902 byte 6 ≠ 0; if none across several batteries, treat as unimplemented | Medium |
| 5 | Fault-bit meanings as firmware truth | Trigger a real fault if safe; record 8905/8906 + 8902 bytes 14–15 | Medium |
| 6 | Temp byte 11 vs 10 = max vs min (firmware truth) | A session where the two bytes differ by >1 °C or invert | Low |
| 7 | Full 8901 auth reply bytes | Live capture of Swap Assistant connecting (full notification reply) | Medium |
| 8 | UART liveness in firmware | Live probe: write 6e400002, watch 6e400003; watch TX during normal operation | Medium |
| 9 | ABI-split contents | Device pull or full Play bundle; `strings` on `libscannative.so` / `libandroidx.graphics.path.so` | Low |
| 10 | BLE chip / BR1601A identity | Physical module label / FCC ID, teardown photo, chip-specific GATT behaviour | Low |
| 11 | Swap `type`/`plat`; battery-control `plat`/`type`; `lock`/`start` ints; `LoginReq.type=4`; `$pwd` meaning | Live API capture (proxy the app's HTTPS traffic with a trusted CA in a debuggable build, or server-side logs) | High (server) |
| 12 | Server status-int meanings (no client enum) | Server documentation or live traces correlating ints with UI labels | Medium |
| 13 | Map-body keys (`batteryAlarm/list`, `asset/inbound|outbound|updateStatus`, `userMotorcycle/add`, reward `withdrawal/apply`, `station/list`) | Live API capture or cleaner decompile of the UI callers | Medium |
| 14 | Cookie names; server device-integrity check at login; release build debuggable? | Live login capture; binary manifest inspection | Low |
| 15 | Cabinet↔server channel | Capture of cabinet network traffic, or cabinet firmware/server code | High (cabinet) |
| 16 | Debug-screen entry path | UI exploration (workspace/settings long-press / hidden menu) | Low |
| 17 | Second Google API key's purpose; AMap runtime keying | Runtime inspection | Low |

---

## 7. File index

| File | What is in it |
|---|---|
| `BATTERY-BLE-PROTOCOL.md` (441 lines) | Full BLE protocol: identity, GATT table, byte layouts, commands, UART verdict, app read sequence, fields table, cloud REST summary, cabinet protocol, interesting code, open questions, deep-pass §11 |
| `BATTERY-FINDINGS-REPORT.md` (1,031 lines) | Consolidated findings: executive summary, BLE protocol, code findings, server-side protocol, full endpoint tables (§5.5), deep pass (§5), open questions, safety notes — no sniffing data |
| `LOG-SNIFFING-RECORDS.md` (315 lines) | All sniffing-log analysis, separate: inventories, timelines, decoded sessions, what the logs do NOT contain |
| `BREAKDOWN-REPORT.md` (this file) | Structured breakdown of the whole reverse engineering, section by section |
| `README.md` | Repo README: summary of key findings with links, contents, safety warning |
| `code/BatteryProtocol.kt` | Kotlin parser (see §4) |
| `code/battery_protocol.py` | Executable Python mirror (see §4) |
| `code/test_battery_protocol.py` | Tests — **63 passed, 0 failed** (executed) |
| `code/SwapBatteryBleClient.kt` | Android BLE client sketch (see §4) |
| `code/README.md` | Code README: run instructions, usage, deep-pass corrections, executed-vs-sketch status |
| `btdump/btd07304512szht250825373/ble.json`, `peripheral/adv.json`, `manifest.json` | BLE clone/profile of the device |
| `.gitignore` | Excludes APK, jadx dumps, RE work files from the repo |

**Not in the repo (local work files, excluded):** the original APK, `apk/` extraction, `jadx-out/` (11,494 files), `jadx2/`, `tools/`, string/class dumps. No secrets are included in any deliverable file (embedded API key values are withheld, presence only).
