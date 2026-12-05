# App vs Web — Swap battery / cabinet system

**Scope:** side-by-side comparison of the two clients that talk to the
same Haitai swap system — the **APP** (Swap Assistant v1.33.0,
`com.hinergi.swap.op`, Android) and the **WEB** (s-swap-manage-web,
Haitai management frontend, Vue 2 SPA, build env `sind` — Indonesia
production). Both speak to the same backend:
`https://s-swap-manage-api.hinergi.com/manage` (the app also uses
`https://s-ebike-manage-api.hiswapgo.com/ebmanage/` for rental/shop;
the web also lists a ride API and a TEST rental host in production).

**Sources:** `BATTERY-BLE-PROTOCOL.md`, `BATTERY-FINDINGS-REPORT.md`
§7 (incl. §7.10 web deep-dive), `BREAKDOWN-REPORT.md`, and the web
API map (481 distinct paths in 94 groups, extracted from the web
frontend's public JS bundles).

**Confidence labels:** **confirmed** = seen in APK bytecode/decompile
or in the web frontend bundles. **Unconfirmed** = server-side behaviour
that only a live, authorised test can settle — above all, whether the
server re-checks role/ownership per endpoint (U-A). No live login, no
live API call, no live BLE connection was done for this comparison.
No secret values are reproduced. Sniffing records are excluded.

**Naming note.** `APP` = present in Swap Assistant v1.33.0.
`WEB` = present in the management web frontend and **absent from the
APK** (verified: 0 hits in `jadx-out/`), unless marked "also in APK".
A web-only endpoint is real API surface on the same backend — the APK
never calls it, but it is reachable from the web app or by a direct
API call with a token.

---

## 1. At a glance

| | APP (Swap Assistant v1.33.0) | WEB (s-swap-manage-web) |
|---|---|---|
| What it is | Android operator app, on the phone, next to the bike/battery | Browser management backend for operators/admins |
| Battery access | **BLE direct** (custom service 0x8900) **+** server API | **Server API only** — no BLE at all |
| Cabinet access | **Server API only** — no cabinet BLE (re-verified, §7.3) | **Server API only** — same backend, wider surface |
| Auth | Phone + SMS code; unsalted MD5; `satoken:` header; no refresh | Phone + password / SMS code + org code; unsalted MD5; `satoken:` header; demo credentials auto-filled via `?isDemo=` |
| Reach | One battery at a time, in BLE range; server calls by SN from anywhere | Any battery / cabinet, by SN/ID, from anywhere with a token |
| Bulk ops | None — one device, one call | Bulk add / import / export, bulk threshold, cabinet merge |
| Firmware | Cannot upgrade anything | **Battery firmware upgrade + upload; motorcycle OTA** |
| Best at | Live battery truth (cells, faults, SOC, current) | Fleet-wide control, inventory, logs, admin |

---

## 2. Battery

### 2.1 How each side reaches a battery

| | APP | WEB |
|---|---|---|
| BLE (0x8900) | **Yes — its only live channel.** Scan (exact-name match), connect by MAC (`TRANSPORT_LE`), handshake, ~1 s poll loop | **No.** A browser has no BLE path to the battery; nothing in the web bundles touches BLE |
| Server API | Yes — `cb0` (8 methods) + `OpService` battery ops, same `/manage` API | Yes — `battery` group (19 paths) + `op/battery` cell/trajectory, same `/manage` API |
| Needs proximity? | BLE: yes, in range. Server: no, any SN from anywhere | No — any SN/ID from anywhere |
| Needs the battery online? | BLE: no — works on a pack in hand, offline from the cloud. Server: yes — the pack must report to the server | Yes — the pack must report to the server |
| Needs a login? | BLE: no login — 17× `0xFF` "auth" only. Server: operator token | Yes — operator/admin token (see §4) |

### 2.2 Battery reads — what each side can see

| Data | APP via BLE | APP via server | WEB via server |
|---|---|---|---|
| Pack voltage / current / SOC | Yes, live, ~1 s poll (8902) | Via `battery/detail` (server's last report) | Via `battery/detail` / `battery/list` |
| SOH | Yes (8902 byte 6; reads 0 — likely "not reported") | In detail DTO if reported | Same as app-via-server |
| Speed, state (Moving/Static/Storage/Sleep), MOS temp, temp extremes, cell count, BMS status | Yes, live (8902) | Partially (state/chargeStatus in DTO) | Partially (same DTO) |
| Per-cell voltages (1–30) | **Yes — only BLE sees these.** 8903/8904/8907, mV, live | **No** — no cell endpoint in the APK | **Yes** — `op/battery/batteryCellInfo` (web only, 0 APK hits) |
| Faults (19 codes) | **Yes — only BLE sees these.** 8905/8906 bitfields, read only when fault flag set | **No live fault feed** — `batteryFault` endpoint exists but has **no UI consumer** in the APK | Via `batteryAlarm/list`, `batteryAlarm/code/list`, `fault/asset/report/battery` — **a different vocabulary** from BLE faults; BLE faults are never sent to the server |
| 8908 (5 bytes, unknown) | Present on device, **never read by the app** | No | No |
| Location (`lonLat`) + owner's phone | **No** — BLE carries no location or phone | **Yes** — `battery/detail/{sn}` returns `lonLat`, `phone`, `userId`, `bindTime`, `cfet`/`dfet` | **Yes** — same detail endpoint |
| GPS trajectory (movement history) | **No** | **No** — 0 APK hits | **Yes** — `op/battery/batteryTrajectory` (web only) |
| Battery life / logs / alarms | Via server `batteryLife`, `batteryLog/list`, `batteryAlarm/list` | Same | Same, plus `batteryInteractionLog/list`, `batteryStorage/list` |
| Model / firmware version | BLE: firmware string from Device Info (0x2A28); server: model lists | Via `battery/model/*` (web only) | Via `battery/model/save|list|delete`, `model/dropdown/list` |

**Headline:** BLE is the only source of live cell voltages and live
fault bits. The server (both clients) is the only source of location,
owner phone, trajectory, and fleet history. The two fault vocabularies
never meet — a BLE fault is invisible to the server, and a server alarm
is invisible over BLE.

### 2.3 Battery controls — what each side can do

| Control | APP via BLE (8910, write-type 2) | APP via server | WEB via server |
|---|---|---|---|
| Sleep `10 01 0A` | Dispatchable in code, **no UI caller** — unreachable from the app as shipped | No server Sleep endpoint | No |
| Charge MOS on/off `11 01 0B/0A` | Yes, UI toggle | Via `setMos` (same effect, remote) | Via `/battery/control/setMos` |
| Discharge MOS / Power Switch on/off `12 01 0B/0A` | Yes, two UI toggles, **byte-identical commands** (alias or copy-paste bug) | Via `setMos` | Via `/battery/control/setMos` |
| Buzzer on/off `13 01 0B/0A` | Yes, UI toggle | Via `setBuzzer` | Via `/battery/control/setBuzzer` |
| Remote restart | **No BLE restart** | Yes — `battery/control/restart` `{plat, sn, type}` | Yes — same |
| Bind / unbind / exchange | **No BLE equivalent** | Yes — `op/battery/bind|unbind|exchange`, `usedSet` | Yes — same endpoints (web lists them too) |
| **Firmware upgrade** | **No** | **No** — 0 APK hits | **Yes, web only** — `/battery/control/upgrade`, `upgradeRetry`, `/batteryVersion/upload?name=`, `fileList`, `upgradeList`. Highest-impact server surface in this system |
| **Retarget reporting server** | **No** | **No** — 0 APK hits | **Yes, web only** — `/battery/control/setReportServer`. Could point a pack's telemetry at another server; whether firmware honours it is unconfirmed (U-D) |
| Bulk add / update / delete / import / export | **No** | **No** | **Yes, web only** — `/battery/add|update|delete|import|export|exportOffline`, warehouse assign import/validate, model save/list/delete |

**Headline:** BLE and server MOS/buzzer are mirrors of each other —
same physical effect, different reach. BLE needs proximity and no
login; server needs a token and the pack online, but works from
anywhere, by SN. Firmware upgrade and report-server retargeting exist
**only on the web**.

---

## 3. Cabinet

### 3.1 The one hard fact

**There is no cabinet BLE — in either client.** Re-verified
exhaustively (§7.3): zero `cabinet` mentions in the BLE layer files,
no cabinet file references any BLE call, and the only UUID factory is
called only with `8900`–`8910`. A cabinet cannot be opened, read, or
controlled over BLE from this app or from any code in it. Every
cabinet action, in both clients, is a server API call — and what the
server then says to the cabinet (the cabinet↔server channel) is in no
code examined here (U-F, the biggest unknown).

### 3.2 Cabinet reads

| Data | APP via server | WEB via server |
|---|---|---|
| Cabinet list / detail / kanban / stats | Yes — `cabinet/list`, `detail/{sn}`, `homepage/list`, `statistics`, `opList` | Yes — same, plus `cabinet/efficiency`, `home/cabinetStatistics` |
| Per-door state | Yes — `doorList[]`: per-door SOC, `batterySn`, `doorStatus`, `boxStatus`, `disabledStatus`, `exchangeable`, `lonLat` | Yes — same detail, plus `cabinet/snList`, `cabinet/batterySn` |
| Door-open events / interaction logs | **No** — 0 APK hits | **Yes, web only** — `cabinetDoorEvent/list`, `cabinetInteractionLog/list`. The audit trail that would show open-all abuse |
| Fleet SOC overview | Via per-cabinet detail | **Yes, in one call** — `cabinetSoc/list`, `cabinetSoc/export` |
| Fault-door / efficiency / disabled-state exports | **No** | **Yes, web only** — `exportFaultDoors`, `exportEfficiency`, `exportReport`, `disable-state/export` |
| Network / coverage map | **No** | **Yes, web only** — `cabinet/networkRecommendation/map` |

### 3.3 Cabinet controls

| Control | APP via server | WEB via server |
|---|---|---|
| Open one slot (swap) | Yes — `cabinet/control/set/swap` `{id, doorId, plat, type, des}` | Yes — same |
| Generic device command (open / disable / enable / restart / set threshold / set volume) | Yes — `cabinet/control/set/base`, codes `OPEN="04"`, `DISABLE="06"`, `ENABLE="07"`, `RESTART="200"`, `SET_THRESHOLD="201"`, `SET_VOLUME="202"` | Yes — same |
| **Open all doors** | Yes — `cabinet/control/open/all` `{id, longitude, latitude, plat, des}` (sends operator GPS coords) | Yes — same |
| Set low-battery threshold | Yes, one cabinet at a time (`SET_THRESHOLD`) | **Yes, in bulk** — `set/threshold/batch`, `threshold/targets` (web only) |
| Put cabinet in/out of service | Yes — `op/cabinet/onshelf|offshelf` | Yes — same |
| Camera bind / unbind | Yes — `cabinet/bindCamera|unbindCamera`, `boundCamera/{cabinetId}` | Yes — plus camera footage downloads (`camera/addDownLoadTask`, `getDownloadUrl` — web only, 0 APK hits) |
| Flow orders (transfer) / sign orders (delivery sign-off) | Yes — `cabinetFlowOrder/*`, `cabinetSignOrder/list|sign|shortageSign` | Yes — plus web-only `signOrder/create`, `signOrder/validate` |
| **Cabinet merge** | **No** — 0 APK hits | **Yes, web only** — `cabinetMerge/pageList|save|update`. Two cabinets become one record |
| Add / import / export cabinets & models | **No** — 0 APK hits | **Yes, web only** — `cabinet/add|import|export`, `model/save|list|delete`, `model/dropdown/list` |
| Cabinet-device management | **No** | **Yes, web only** — `cabinetDevice/add|delete|import|list|update` |
| Site attach / status / start / suspend | Yes — `site/cabinet/add|remove`, `site/cabinet/status`, `site/startOperation|suspendOperation` | Yes — same |

**Headline:** the app and the web share the same cabinet control
core (swap, base codes, open-all). The web adds bulk, merge, import/
export, device management, and the door-event audit trail — the
things that matter at fleet scale, and the log that would catch
abuse of the shared controls.

---

## 4. Auth — the two very different gates

| | APP | WEB |
|---|---|---|
| Login (BLE) | **No login.** Write 17× `0xFF` to 8901; any reply starting `0x00` passes. No secret, no challenge, no crypto. Anyone in BLE range who connects is "authenticated" | N/A — no BLE |
| Login (server) | Phone + SMS code (`user/loginCode/{phone}`); `LoginReq{areaCode, email=null, phone, pwd, merchantCode, type=4}`; credential is **unsalted MD5 hex**; token in plain SharedPreferences; no refresh (201/202 forces re-login) | Phone + password **or** SMS code, + org code (机构码); same unsalted MD5; same `satoken:` header; token in `localStorage`; refresh endpoint defined but never called |
| Token | `satoken: <token>` header, bare (no `Bearer`) | Same `satoken:` header |
| Extra web-only gates / holes | — | **Demo credentials** auto-filled via `?isDemo=` (W-01, critical, unconfirmed live); **token leaked in a URL** to a test data-monitor domain (W-02); **no CAPTCHA / rate limiting** visible (W-04); authorisation **client-side only** in the frontend (`roleOps` in `localStorage`, W-06) |
| Admin escalation | Not in the APK: no admin password change, no role config | **Web only** — `POST /account/adminUpdatePwd/{accountId}` (change any operator's password by ID, H-2) and `/role/permissionConfig` (grant permissions, H-3). Server-side checks unconfirmed |
| Server re-check of role/ownership | **Unconfirmed for every endpoint** (U-A) | **Unconfirmed for every endpoint** (U-A) |
| Anti-tamper / root detection | **None** in the APK (confirmed absent) | None visible in the web frontend |

**Headline:** BLE has effectively no auth at all. Server auth is
token-only in both clients, with the same weak password hashing — and
the web adds two more ways in (demo credentials, leaked token) plus
the only admin-escalation surface. In both cases the open question is
the same: does the server re-check anything beyond "valid token"?

---

## 5. Data — what each side sees that the other misses

| Field / data | APP (BLE) | APP (server) | WEB (server) |
|---|---|---|---|
| Live cells, live faults, live current/SOC | ✅ only here | ❌ | ❌ (cell info / trajectory only, not live) |
| Battery location + owner's phone | ❌ | ✅ `battery/detail` | ✅ same |
| GPS trajectory | ❌ | ❌ | ✅ web only |
| Fleet SOC, efficiency, fault doors | ❌ | ❌ (per-cabinet only) | ✅ `cabinetSoc`, exports |
| Door-event / interaction audit logs | ❌ | ❌ | ✅ web only |
| Admin accounts, roles, permissions | ❌ | ❌ | ✅ web only |
| User money (deposits, refunds, withdrawals, coupons) | ✅ via server (deposits, late fees, coupons, reward withdrawal) | ✅ | ✅ web only: `deposit/refund`, bulk user exports, financial review, `biz/user/amount/add` |
| Motorcycle remote start/lock, OTA | ✅ via server (`control/start|lock`) | ✅ | ✅ web only: motorcycle OTA + version management |
| NFC cards, camera footage, agent money | ❌ | ❌ | ✅ web only |

---

## 6. Feature table

`✅` = present. `—` = absent. `⚠` = present but limited / unconfirmed.

| Feature | APP | WEB | Notes |
|---|---|---|---|
| Read live pack status (V/A/SOC/SOH/state/temps) | ✅ BLE | ⚠ server's last report | ⚠ server's last report |
| Read live cell voltages (1–30) | ✅ BLE only | — | ⚠ cell info (not live) |
| Read live fault bits (19 codes) | ✅ BLE only | — (fault endpoint has no UI consumer) | ⚠ server alarms, different vocabulary |
| Read 8908 | — (never read) | — | — |
| Sleep battery | ⚠ dispatchable, no UI caller | — | — |
| Charge MOS on/off | ✅ BLE | ✅ server `setMos` | ✅ server `setMos` |
| Discharge MOS / Power off | ✅ BLE | ✅ server `setMos` | ✅ server `setMos` |
| Buzzer on/off | ✅ BLE | ✅ server `setBuzzer` | ✅ server `setBuzzer` |
| Remote battery restart | — | ✅ | ✅ |
| Battery bind / unbind / exchange | — | ✅ | ✅ |
| Battery firmware upgrade | — | — | ✅ web only |
| Retarget battery reporting server | — | — | ✅ web only |
| Bulk battery add/import/export | — | — | ✅ web only |
| Battery GPS trajectory | — | — | ✅ web only |
| Open one cabinet slot | — | ✅ | ✅ |
| Open **all** cabinet doors | — | ✅ | ✅ |
| Cabinet disable / enable / restart / threshold / volume | — | ✅ | ✅ |
| Bulk cabinet threshold set | — | — | ✅ web only |
| Cabinet merge | — | — | ✅ web only |
| Cabinet import / export / models | — | — | ✅ web only |
| Door-event / interaction logs | — | — | ✅ web only |
| Cabinet-device management | — | — | ✅ web only |
| Camera bind | — | ✅ | ✅ |
| Camera footage download | — | — | ✅ web only |
| Admin password change (any operator) | — | — | ✅ web only |
| Role / permission config | — | — | ✅ web only |
| User primitives by ID (incl. deposit/refund, bulk export) | ⚠ partial (phone, deposits, packages) | ⚠ partial | ✅ full, web only |
| Motorcycle remote start/lock | — | ✅ | ✅ |
| Motorcycle OTA / firmware | — | — | ✅ web only |
| Reward withdrawal / financial review | — | ✅ | ✅ |
| NFC card bind/unbind | — | — | ✅ web only |
| File upload | — | ✅ | ✅ (web `files` group) |

---

## 7. Lists

### 7.1 App-only

- BLE live reads: pack status, per-cell voltages, fault bits (8902–8907)
- BLE direct controls: Sleep (dispatchable, no UI), Charge MOS,
  Discharge MOS / Power Switch, Buzzer (8910, write-type 2)
- BLE auth: 17× `0xFF` to 8901, reply starting `0x00`
- Nordic UART service present on the device (never used by the app)
- 8908 (never read) and 8909 (defined, discarded)
- Hidden debug battery screens in the release build
- Exact-name BLE scan matching; Device Info reads (model, firmware, MAC)

### 7.2 Web-only

- Battery firmware upgrade + upload (`upgrade`, `upgradeRetry`,
  `/batteryVersion/upload|fileList|upgradeList`)
- `setReportServer`
- Bulk battery ops (add/update/delete/import/export/`exportOffline`,
  warehouse assign, model management)
- Battery cell info + GPS trajectory
- Bulk cabinet threshold, cabinet merge, cabinet import/export,
  cabinet-device management, `cabinetSoc`, efficiency / fault-door /
  disabled-state exports, network recommendation map
- Door-event + interaction logs (battery and cabinet)
- Camera footage downloads
- Admin password change by ID, role/permission config
- Full user primitives by ID (incl. `deposit/refund`, bulk exports),
  financial review, `biz/user/amount/add`, agent money
- Motorcycle OTA + version management, NFC cards
- Demo-credential autofill (`?isDemo=`), token-in-URL leak,
  client-side-only roles

### 7.3 Both (shared surface)

- Server battery control: restart / setMos / setBuzzer (by SN)
- Server battery bind / unbind / exchange, `batteryLife`,
  `batteryFault`, logs, alarms, list/detail
- Server cabinet control: swap one slot, `set/base` device codes,
  open-all-doors, onshelf/offshelf, camera bind/unbind
- Flow orders, sign orders, site attach/status
- Server auth: unsalted MD5 credential, `satoken:` header,
  `{code, msg, data}` envelope, 201/202 force logout, no refresh
- Motorcycle remote start/lock; deposits/packages/coupons;
  reward withdrawal; product orders; file upload

### 7.4 Neither (not in either client)

- Cabinet BLE (confirmed absent in both)
- Battery firmware signature verification (no evidence in either
  client — unconfirmed, U-C)
- Server-side role/ownership re-checks (no evidence in either
  client — unconfirmed, U-A)
- The cabinet↔server channel (in neither codebase — unconfirmed, U-F)
- BLE→server telemetry upload (BLE faults are never sent to the server)

---

## 8. What this means

1. **The app is the only live window into a battery.** Cells, faults,
   current, SOC — all of it is BLE-only. If you want to know what a
   pack is actually doing right now, the app (or a rebuilt BLE
   client) is the only way.
2. **The web is the only fleet window.** Bulk ops, firmware, merge,
   exports, audit logs, admin — all web-only. If you want to change
   many packs/cabinets at once, or push firmware, the web is the only
   way.
3. **The dangerous primitives are shared.** MOS off and open-all-doors
   exist in both clients, over the same server API. The web just adds
   easier ways to reach them (bulk, demo creds, leaked token, admin
   escalation).
4. **The auth gap is the same on both sides.** BLE: no auth. Server:
   token-only, with the server-side re-check unconfirmed. One
   authorised live request (low-privilege token vs an admin endpoint,
   403 vs 200) settles the single most important open question for
   the whole system.
5. **The cabinet's own channel is the blind spot in both.** Every
   cabinet command ends at the server in both clients; what the
   server says to the cabinet is in neither codebase.
