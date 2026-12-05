# Swap Assistant Battery — BLE Protocol (Reverse Engineering)

Standalone reverse-engineering of the battery BLE protocol used by
**Swap Assistant v1.33.0** (`com.hinergi.swap.op`, Haitai) and its
**BR1601A** battery (firmware `Ver1.0.0_250221`).

This is independent work on a battery system — not related to any other app.
The battery is read over Bluetooth Low Energy through a custom service
**0x8900**; the protocol, the switch commands, the cabinet API and the
working code are all documented here.

## Key findings

- **Battery switch found.** Characteristic **8910**, 3-byte
  write **with response** (write-type 2): Sleep `10 01 0A`, Charge MOS `11 01 0B` / `11 01 0A`,
  **Discharge MOS / Power Switch `12 01 0B` / `12 01 0A`**,
  Buzzer `13 01 0B` / `13 01 0A`. There is no separate "swap" or "relay"
  command over BLE — switching the battery output on/off *is* the
  discharge-MOS command. (Full table: `BATTERY-BLE-PROTOCOL.md` §3.9)
- **Auth is 17 bytes of `0xFF`.** To talk to the battery you write seventeen
  `0xFF` bytes to characteristic 8901 and the BMS answers with a reply
  starting `0x00`. No secret, no challenge, no crypto — anyone in BLE range
  who can connect can authenticate and switch the battery.
  (`BATTERY-BLE-PROTOCOL.md` §3.8)
- **Battery data is fully decoded.** 8902 pack status (voltage, current, SOC,
  SOH, MOS temp, temp extremes, cell count, BMS status, fault flag), 8903/8904
  20 cell voltages (~3.9–4.1 V each; the 20-cell sums match pack voltage
  within 1–6 mV), 8905/8906 fault registers (19 codes), 8907 empty cells 21–30.
  (`BATTERY-BLE-PROTOCOL.md` §3, §6)
- **Cell-spread sign bug in the app.** Swap Assistant stores the cell spread
  as `min − max` (always ≤ 0), so its "> 100 mV" warning can never fire. The
  correct value is `max − min`; the code in this repo uses the correct one.
  (`BATTERY-BLE-PROTOCOL.md` §3.2)
- **UART is unused.** The battery exposes the Nordic UART service
  (6e400001, same UUIDs as the Fardriver controller modules) but the app
  never touches it — no Fardriver frames, no UART traffic in any log.
  The battery is read exclusively via 0x8900.
  (`BATTERY-BLE-PROTOCOL.md` §4)
- **Cabinet protocol is server-side only.** There is no cabinet BLE in the
  APK. All cabinet interaction (swap, open slot, open all doors, flow/sign
  orders, camera bind) goes through the management REST API.
  (`BATTERY-BLE-PROTOCOL.md` §8)
- **8908 is unknown.** A 5-byte characteristic the app never reads; byte 0
  varies (0x38 vs 0x00). Possibly cycle count — no evidence.
  (`BATTERY-BLE-PROTOCOL.md` §3.7)
- **MAC rotates.** Batteries advertise as `BTD…` with a rotating MAC
  (tail `0E:34:34` constant). The digits after `BTD` vary per battery —
  only `BTD` is fixed. Identify by advertised name, never by MAC.
  (`LOG-SNIFFING-RECORDS.md` §5)

## Potential sweep — every state-changing surface (2026-12-05)

`BATTERY-FINDINGS-REPORT.md` §7 covers **all interesting code that can
change state, via BLE or server** — battery and cabinet alike:

- **Battery BLE:** exhaustive inventory — only one write path, a closed
  command set of exactly 5 types. Sleep is dispatchable in code but
  unreachable from the UI.
- **Battery server:** restart / setMos / setBuzzer, bind / unbind /
  exchange, batteryLife / batteryFault, plus web-only items not in the
  APK — **firmware upgrade** and `/battery/control/setReportServer`
  (retarget a battery's reporting).
- **Cabinet BLE:** re-verified negative — no cabinet BLE exists.
- **Cabinet server:** swap one slot, open-all-doors (with operator GPS
  coords), door codes, flow / sign orders, camera bind, plus web-only
  bulk threshold, cabinet merge, and door-event logs.
- **Web battery (local only, §7.10):** firmware upgrade
  (`/battery/control/upgrade` + `upgradeRetry` + `/batteryVersion/upload`),
  `setReportServer`, bulk add / delete / import / export (incl.
  `exportOffline` and warehouse assignment), cell info + GPS
  trajectory, and battery logs / alarms / interaction logs — all gated
  only by the web auth findings (demo credentials, token in
  localStorage + URL leak, unsalted MD5, client-side-only roles).
- **Web cabinet (local only, §7.10):** bulk threshold set, sign-order
  create / validate, cabinet merge, SOC + efficiency + fault-door
  exports, door-event + interaction logs, cabinet-device management,
  and onshelf / offshelf — gated by the same web auth findings, with
  admin password change and role / permission config as the
  escalation primitives.
- **Other potential:** motorcycle remote start / lock, deposits,
  coupons, **reward withdrawal**, product orders, charging piles,
  file upload, hidden debug screens, admin password change,
  role / permission config, and user primitives by ID (incl.
  deposit / refund and bulk exports).
- **6 attack chains in principle only**, an OWASP Top 10 mapping, and
  6 new unknowns — each marked confirmed vs unconfirmed, no live
  testing. Sniffing records remain excluded from the findings report.
- **App vs Web:** [`APP-VS-WEB-COMPARISON.md`](APP-VS-WEB-COMPARISON.md)
  compares the two clients side by side — battery BLE vs server
  control, cabinet server control in both, auth (17× `0xFF` vs
  Sa-Token + MD5 + demo creds), and what each side sees that the other
  misses. Headline: BLE is the only live window into a battery
  (cells, faults); the web is the only fleet window (bulk ops,
  firmware upgrade, merge, exports, admin); the dangerous primitives
  (MOS off, open-all-doors) are shared.

## What's in this repo

| Path | What it is |
|---|---|
| [`BATTERY-BLE-PROTOCOL.md`](BATTERY-BLE-PROTOCOL.md) | The protocol report: device identity + advertisement decode, full GATT table, per-characteristic byte layouts, battery-switch commands, UART verdict, app read sequence, battery fields summary, cloud REST API, cabinet protocol + API map, 15 interesting-code findings, open questions. |
| [`LOG-SNIFFING-RECORDS.md`](LOG-SNIFFING-RECORDS.md) | The nRF Connect example / sniffing records, separately: which log files exist (only 2 distinct sessions in 8 files), per-log timelines, the two decoded sessions side by side with arithmetic, MAC/advertisement observations, the reliable-write / Error 8 disconnect, and what the logs do *not* contain (no writes, no notifications, no app traffic). |
| [`BATTERY-FINDINGS-REPORT.md`](BATTERY-FINDINGS-REPORT.md) | The findings report: RE protocol + code + server-side findings, **excluding** sniffing results — now including §7, the potential sweep of every state-changing surface (battery + cabinet, BLE + server), 6 attack chains in principle only, and an OWASP mapping. |
| [`BREAKDOWN-REPORT.md`](BREAKDOWN-REPORT.md) | Per-service / characteristic / command and per-API-service / endpoint / DTO breakdown, 29 findings, 17 unknowns, file index. |
| [`APP-VS-WEB-COMPARISON.md`](APP-VS-WEB-COMPARISON.md) | App vs Web comparison: Swap Assistant APK vs Haitai manage web, side by side — battery (BLE vs server), cabinet (server in both), auth, data each side sees/misses, feature table, app-only / web-only / both lists. |
| [`code/`](code/) | Working code: pure Kotlin parser (`BatteryProtocol.kt`), an executable Python mirror (`battery_protocol.py`, **63/63 tests passing** against the exact sniffing-record bytes), an Android BLE client sketch (`SwapBatteryBleClient.kt`), and [`code/README.md`](code/README.md) with run instructions. |
| `btdump/` | The BLE clone/profile of device `BTD07304512SZHT250825373` (`ble.json`, `peripheral/adv.json`) the advertisement decode is based on. |

## ⚠️ Safety warning

The switch commands are real and immediate. `12 01 0A` (discharge MOS /
power switch off) **cuts battery output** — the bike loses power.
Only run the code against **your own battery**, with the bike safe
(not riding, on a stand, nobody depending on the output). Never send
commands to a battery you do not own — the 8901 "auth" has no secret, so
anyone in BLE range who can connect can authenticate and switch it.

## What is NOT in this repo

No APK binary, no decompiled APK dump, no raw log files, no API keys,
tokens or secrets of any kind. The two Google API keys found embedded in
the APK are **not** reproduced anywhere here. The original nRF log files
stay with their owner and are not committed.

## Method

APK decompiled with jadx 1.5.2; where the decompile of the main battery
parser was flagged incorrect, field offsets, fault-flag polarity, min/max
selection and the cell-diff formula were verified against raw Dalvik
bytecode with androguard (findings marked `[bytecode]` vs `[jadx]`).
Decodes are cross-checked against the sniffing records (20-cell sums match
pack voltage within 1–6 mV). Confidence is labelled throughout:
**confirmed** / **likely** / **guess** — and unknowns are stated as unknown,
not guessed.
