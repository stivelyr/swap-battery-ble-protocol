# Swap Assistant — Reverse-Engineering Findings Report

**Subject:** Swap Assistant v1.33.0 (`com.hinergi.swap.op`, vendor/OEM Haitai) and its
BR1601A swap battery — battery BLE protocol, app code, and server-side protocol.

**Scope:** standalone findings report. Not related to any other app. This report
covers the protocol and the code only. The nRF Connect example / sniffing
records were analysed separately and are **deliberately excluded** from this
document — no sniffing sessions, no per-session values, no timelines appear here.

**Sources:** `BATTERY-BLE-PROTOCOL.md` (the full protocol report, cited as
"Protocol §…"), `README.md` (repo overview), `code/README.md` (working code).
The APK was decompiled with jadx 1.5.2 (11,494 `.java` files); where the
decompile of the main battery parser (`qf3`) was flagged incorrect, field
offsets, fault-flag polarity, min/max selection and the cell-diff formula were
verified against raw Dalvik bytecode with androguard. Findings verified that
way are marked **[bytecode]**; findings from jadx output only are **[jadx]**.

**Confidence labels:** **confirmed** = seen in bytecode or in the decompiled
code; **likely** = follows from the code; **guess** = speculative, labelled
as such.

---

## 1. Executive summary

Swap Assistant is the operator app for a battery-swap system: it reads a
swappable lithium battery over Bluetooth Low Energy, lets an operator switch
the battery's output on and off, and talks to a cloud backend that runs the
swap cabinets and the swap itself.

What was reverse engineered:

- **The battery BLE protocol** — a custom GATT service `0x8900` carrying
  pack status, 20 cell voltages, fault registers, a trivial "auth" handshake
  and 3-byte switch commands (Protocol §2–§3).
- **The app's code** — the BLE manager, parser, command sender, handshake
  and a hidden debug battery screen, plus a working re-implementation of the
  protocol in Kotlin and Python (Protocol §5, §9; `code/`).
- **The server-side protocol** — a cloud REST API for batteries, cabinets and
  motorcycles; the cabinet side is server-side only, with no cabinet BLE
  anywhere in the app (Protocol §7–§8).

Top findings:

1. **The battery switch was found.** Characteristic 8910, 3-byte
   write-type 2 with response: Sleep `10 01 0A`, Charge MOS `11 01 0B`/`0A`,
   Discharge MOS / Power Switch `12 01 0B`/`0A`, Buzzer `13 01 0B`/`0A`.
   There is no separate "swap" or "relay" command over BLE — switching the
   battery output on/off *is* the discharge-MOS command.
2. **The BLE "auth" has no secret.** Write seventeen `0xFF` bytes to
   characteristic 8901; any reply starting with `0x00` passes. No
   per-device secret, no challenge, no crypto — anyone in BLE range who can
   connect can authenticate and switch the battery.
3. **Battery data is fully decoded from the parser.** 8902 pack status
   (voltage, current, SOC, SOH, MOS temp, temp extremes, cell count, BMS
   status, fault flag), 8903/8904 cell voltages, 8905/8906 fault registers
   (19 codes), 8907 cells 21–30.
4. **The app has a cell-spread sign bug.** It stores the spread as
   `min − max` (always ≤ 0), so its "> 100 mV" warning can never fire.
   The re-implementation uses the correct `max − min`.
5. **The Nordic UART service is unused.** The battery exposes the same
   Nordic UART UUIDs as the Fardriver controller modules, but the app never
   touches them — no UART UUID, no UART traffic, no Fardriver frames in the
   code. The battery is read exclusively via 0x8900.
6. **The cabinet protocol is server-side only.** No cabinet BLE exists. All
   cabinet interaction (swap, open slot, open all doors, flow/sign orders)
   goes through the management REST API; the phone never talks to the
   cabinet directly.
7. **The server mirrors the BLE commands.** The backend exposes
   `manage/battery/control/restart`, `setMos` and `setBuzzer`, plus operator
   battery bind/unbind/exchange and remote motorcycle start/lock.
8. **8908 is unknown.** A 5-byte characteristic the app never reads, with
   live data in byte 0. The most likely place new information is hiding.
9. **Working code was delivered and tested.** A pure Kotlin parser, an
   Android BLE client sketch, and an executable Python mirror whose tests
   pass 55/55.
10. **Potential sweep (§7, 2026-12-05).** Every state-changing surface
    was inventoried — battery BLE (5 commands, closed set), battery
    server, cabinet server (no cabinet BLE, re-verified), plus
    admin/role/user/money/motorcycle/NFC/camera/OTA surfaces. New
    headline items: web-only battery firmware upgrade
    (`/battery/control/upgrade` + `/batteryVersion/upload`), web-only
    `setReportServer` (retarget a battery's reporting), web-only admin
    password change (`/account/adminUpdatePwd/{id}`) and role config
    (`/role/permissionConfig`) — none of them in the APK, all
    unconfirmed server-side.

---

## 2. Battery BLE protocol findings

Sources: Protocol §1–§6. All byte layouts below come from the app's parser
(`qf3.java`, `fg3.java`), verified against Dalvik bytecode where marked.

### 2.1 Device identity

| Item | Value |
|---|---|
| Advertised name | `BTD07304512` + 12-char serial suffix |
| Model | `BR1601A` (Device Information 0x2A24) |
| Firmware | `Ver1.0.0_250221` (0x2A28) |
| System ID (0x2A23) | the current MAC |
| Appearance (0x2A01) | `00-00` (Unknown) |

**Name format (confirmed).** `BTD` + `07304512` (fixed model/batch code, the
same on every device seen) + a 12-char serial that looks like factory code +
date + sequence (e.g. `GDHC250706221`, `SZHT250825373`).

**MAC rotation (confirmed).** Different MACs were seen for devices of this
class, all sharing the tail `0E:34:34`, while the top bytes look random.
This is classic resolvable-random / rotating MAC behaviour — or several
physical batteries sharing a MAC suffix block. Either way: **do not
identify a battery by MAC alone.** Identify by advertised name
(`BTD07304512…`, exact match — the app itself matches by exact name, see
§2.5) and/or by the serial in the name.

**Advertisement decode (confirmed, from `btdump/…/peripheral/adv.json`).**
41 bytes, 250 ms interval, 1M PHY, connectable, scannable, legacy PDU:

```
02 01 06                                  Flags: LE General Discoverable, BR/EDR not supported
19 09 42 54 44 30 37 33 30 34 35 31 32      Complete Local Name (24 bytes)
      53 5A 48 54 32 35 30 38 32 35 33 73  -> "BTD07304512SZHT250825373"
07 FF A0 1D 02 0E 34 34                   Manufacturer Specific Data
      company ID 0x1DA0 (LE bytes A0 1D), payload: 02 0E 34 34
03 19 00 00                               Appearance: 0x0000 (Unknown)
```

- Company ID `0x1DA0` is not a recognisable SIG-assigned vendor ID for a
  major brand; treat as vendor-private (unverified — no SIG lookup was done).
- Manufacturer payload byte 0 (`0x02`) is unknown. Bytes 1–3 (`0E 34 34`)
  are the last 3 bytes of the MAC — the MAC tail is visible in the
  advertisement even before connecting.

**Name-read truncation quirk (confirmed).** Reading Device Name (0x2A00)
returns only 20 bytes of the 25-char name — the default ATT MTU (23 →
20-byte payload) cuts the read short. The app never reads 0x2A00 (it takes
the name from the scan result), so it is unaffected — but anyone reading the
name over GATT must negotiate a larger MTU or use the advertisement instead.

### 2.2 GATT table

From `btdump/…/ble.json`. Properties use BLE numeric values: `2`=Read,
`8`=Write, `12`=Write+Write-No-Response, `16`=Notify, `18`=Notify+Read,
`24`=Notify+Write. Full 128-bit UUIDs are
`0000XXXX-0000-1000-8000-00805f9b34fb` (built in code:
`jadx-out/sources/defpackage/of3.java:27-28`).

| Service | Characteristic | UUID (16-bit) | Properties | CCCD |
|---|---|---|---|---|
| Generic Access 0x1800 | Device Name | 2A00 | R | – |
| Generic Access 0x1800 | Appearance | 2A01 | R | – |
| Device Information 0x180A | System ID | 2A23 | R | – |
| Device Information 0x180A | Model Number String | 2A24 | R | – |
| Device Information 0x180A | Software Revision String | 2A28 | R | – |
| Nordic UART 6e400001-… | RX | 6e400002-… | W, WNR | – |
| Nordic UART 6e400001-… | TX | 6e400003-… | N | yes |
| Custom 0x8900 | **8901 — auth / notify channel** | 00008901-… | N, W | yes |
| Custom 0x8900 | **8902 — pack status** | 00008902-… | R | – |
| Custom 0x8900 | **8903 — cells 1–10** | 00008903-… | R | – |
| Custom 0x8900 | **8904 — cells 11–20** | 00008904-… | R | – |
| Custom 0x8900 | **8905 — fault register A** | 00008905-… | N, R | yes |
| Custom 0x8900 | **8906 — fault register B** | 00008906-… | N, R | yes |
| Custom 0x8900 | **8907 — cells 21–30 (empty)** | 00008907-… | R | – |
| Custom 0x8900 | **8908 — unknown, never read by app** | 00008908-… | R | – |
| Custom 0x8900 | **8910 — command channel** | 00008910-… | N, W | yes |

Note: there is **no 0x8909 characteristic on the device**, although the app
defines a UUID constant for it and discards it (see §3, item 6).

### 2.3 8902 — pack status (20 bytes, read)

Layout from the app's parser (`jadx2/qf3.java`, field offsets and fault-flag
polarity **[bytecode]**-verified). All multi-byte integers in the 0x8900
service are **big-endian** — confirmed by the parser
(`ByteBuffer.order(BIG_ENDIAN)`, `qf3.java` / `fg3.java: j()`); little-endian
gives nonsense values, so BE is certain.

| Offset | Size | Type | Field |
|---|---|---|---|
| 0 | 1 | u8 | **State** — 0=Moving, 1=Static, 2=Storage, 3=NormalSleep, 4=DeepSleep, else Unknown (`nb0.java`) |
| 1 | 2 | u16 BE | **Pack voltage** — /100 → volts |
| 3 | 2 | i16 BE | **Pack current** — /100 → amps, signed |
| 5 | 1 | u8 | **SOC** — % (0–100) |
| 6 | 1 | u8 | **SOH** — % |
| 7 | 1 | u8 | **Speed** — km/h |
| 8 | 1 | u8 | **Unknown** — never read by the app |
| 9 | 1 | u8/i8 | **MOS temperature** — °C |
| 10 | 1 | u8/i8 | **Temp extreme A** — °C |
| 11 | 1 | u8/i8 | **Temp extreme B** — °C |
| 12 | 1 | u8 | **Unknown** — never read by the app |
| 13 | 1 | u8 | **Cell count** |
| 14 | 1 | u8 | **BMS status code** — 0=Normal, 1=Under-voltage, 2=Over-voltage, 3=Discharge over-current, 4=Charge over-current, 5=Short circuit, 6=Low temp, 7=High temp, 8=MOS error, 9=Cell diff, 10=Balancing, else shown as hex (`p70.java:211-281`) |
| 15 | 1 | u8 | **Fault flag** — `== 1` → fault present **[bytecode]**; when set, the app reads 8905/8906 for detail |
| 16–19 | 4 | — | **Unknown** — never read by the app (see §5) |

### 2.4 8903 / 8904 / 8907 — cell voltages (20 bytes each, read)

Each is **10 × u16 BE, millivolts**. Parser `fg3.j()` wraps the 20 bytes in
a big-endian `ByteBuffer`, reads 10 shorts, and **skips any value equal to
`0xFFFF`** (absent cell). The app concatenates 8903 + 8904 + 8907 into one
cell list (Protocol §3.2–§3.4).

- **8903** — cells 1–10.
- **8904** — cells 11–20.
- **8907** — cells 21–30. The app reads it as a third cell block; on this
  20-cell pack every value is `0xFFFF`, so it contributes zero cells.
  **Likely**: the slot for cells 21–30 on larger packs, unpopulated here.
  The pack reports 20 cells (8902 byte 13), consistent.

Min / max / spread: the app computes min via `g61.F0` (minOrNull) and max
via `g61.G0` (maxOrNull) — **[bytecode]**-verified.

**Cell-diff sign bug (confirmed, [bytecode]).** The app stores the spread as
`min − max` (Dalvik `sub-int v2, v22, v23`, v22=min, v23=max), so the value
is always ≤ 0. The debug screen highlights the diff when it exceeds 100 mV
(`p70.java:284`, `i12 > 100`), which can therefore never fire. The intended
value is clearly `max − min`. This is a bug in Swap Assistant, not in the
battery. The working code in `code/` uses the correct formula.

### 2.5 8905 / 8906 — fault registers (read + notify)

Both registers are read by the app **only when the 8902 fault flag (byte 15)
is set** — **[bytecode]**: `iget-boolean f; if-eqz → jump to emit block`,
i.e. fault==false skips the reads, fault==true falls through to read 8905
then 8906. (jadx's decompile inverts this condition; the bytecode is
authoritative.) The bit meanings below are **decompile-derived, never
exercised by a live fault** — a capture with a real fault would confirm
them (Protocol §3.5–§3.6).

**8905 — fault register A (8 bytes).** Bit tests from `qf3.java` case 6, via
`fg3.i(value, bit) = ((value >> bit) & 1) == 1`:

| Offset | Meaning |
|---|---|
| 0 | Unknown, never read by the app. **Guess**: equals length−1 (8906 byte 0 is `0x06` for a 7-byte value) — or a version/count. No evidence. |
| 1 | bit 2 = Charge over-current · bit 3 = Discharge over-current · bit 4 = Short circuit · bit 5 = Charge high temp · bit 6 = Discharge high temp · bit 7 = Charge low temp |
| 2 | bit 0 = Discharge low temp · bit 1 = Charge MOS bad · bit 2 = Discharge MOS bad · bit 3 = Internal comm error |
| 3–7 | Unread by the app |

**8906 — fault register B (7 bytes):**

| Offset | Meaning |
|---|---|
| 0 | Unknown, never read (see 8905 note). |
| 1–4 | Unread by the app |
| 5 | bit 0 = Cell diff large · bit 1 = Total over-voltage · bit 2 = Total under-voltage · bit 3 = Ultra high temp · bit 4 = MOS high temp · bit 5 = Env low temp · bit 6 = Env high temp · bit 7 = Cell fail |
| 6 | bit 3 = Battery lost (other bits of byte 6 unused by the app) |

Full fault list (19 codes, `z90.java`), with Chinese descriptions from the
vendor SDK, untranslated: CHARGE_OVER_CURRENT, DISCHARGE_OVER_CURRENT,
SHORT_CIRCUIT, CHARGE_HIGH_TEMP, DISCHARGE_HIGH_TEMP, CHARGE_LOW_TEMP,
DISCHARGE_LOW_TEMP, CHARGE_MOS_BAD, DISCHARGE_MOS_BAD, INTERNAL_COMM_ERROR,
CELL_DIFF_LARGE, TOTAL_OVER_VOLTAGE, TOTAL_UNDER_VOLTAGE, ULTRA_HIGH_TEMP,
MOS_HIGH_TEMP, ENV_LOW_TEMP, ENV_HIGH_TEMP, CELL_FAIL, BATTERY_LOST.

### 2.6 8908 — unknown (5 bytes, read)

**Never read by the app** — no reference to it in the parser (`qf3` reads
8902/8903/8904/8907/8905/8906 only; `of3` defines the UUID but nothing
consumes it). Byte 0 is live data that varies between observations, while
bytes 1–4 are zero. **Guess** (weak): cycle count — but there is no
supporting evidence at all. Needs a targeted capture: read 8908 on
batteries with known cycle counts / known states and correlate (Protocol
§3.7).

### 2.7 8901 — auth / notification channel (notify + write)

Not a telemetry characteristic. Handshake, from `jadx2/cg3.java`
(Protocol §3.8):

1. Enable notifications on 8901 (`gf0.d(service 8900, char 8901)`).
2. Wait 500 ms.
3. Write the **auth payload: 17 bytes, all `0xFF`** (`of3.j`, built in
   `of3.java` static init: `byte[17]`, every byte `-1`).
4. Wait up to **5 s** for an 8901 notification (`bg3` awaits a deferred
   filled by the 8901-filtered notification flow, `ag3` + `xf3`).
5. Success = response non-empty **and byte[0] == `0x00`**; anything else
   throws `Auth failed: invalid response <bytes>` (`cg3.java`).

So the "authentication" is: write seventeen `0xFF` bytes, check the BMS
answers with a leading `0x00`. There is no per-device secret, no challenge,
no crypto. Anyone who can connect can authenticate (**confirmed** — see
also §3, item 1). The expected response bytes beyond "first byte `0x00`"
are unknown.

### 2.8 8910 — command channel (notify + write) — the battery switch

All battery commands are 3-byte writes **with response (write-type 2, bytecode-verified — deep-pass correction: earlier versions said write-without-response)**,
`ff0.java`) to 8910, service 0x8900. Commands are only accepted after a
successful handshake, otherwise `IllegalStateException("Device not ready")`
(`fg3.c`, `jadx2/fg3.java`). First bytes **[bytecode]**-verified from
`Lfg3;->c` (const 16/17/18/19 + `fill-array-data` payload `10 01 0a` for
Sleep). Protocol §3.9.

| Command (app name, `ny5` type) | Bytes (on = `0x0B`, off = `0x0A`) | UI entry |
|---|---|---|
| **Sleep** (`my5`, "Sleep") | `10 01 0A` (fixed, no on/off) | No caller found in the decompile — defined but apparently untriggered |
| **Charge MOS** (`jy5`, "ChargeMos") | `11 01 0B` / `11 01 0A` | `m80.java` toggle → `bb0.a` → `fg3.c` |
| **Discharge MOS / Power switch** (`ky5` "DischargeMos" **and** `ly5` "SetPowerSwitch") | `12 01 0B` / `12 01 0A` | `n80.java` / `o80.java` toggles |
| **Buzzer** (`iy5`, "Buzzer") | `13 01 0B` / `13 01 0A` | `l80.java` toggle |

**This is the battery switch.** There is no separate "swap" or "relay"
command over BLE — switching the battery output on/off is the
discharge-MOS command `12 01 0B` (on) / `12 01 0A` (off) on 8910. The same
bytes are sent by both the "Discharge MOS" toggle and the "Power Switch"
toggle.

**Quirk (confirmed, [bytecode]): SetPowerSwitch and DischargeMos produce
byte-identical commands.** Both branches load const `18` (`0x12`) as the
first byte. Either the BMS treats "power switch" as the discharge MOS (so
the two UI toggles are aliases for one function), or the app has a
copy-paste bug and one of them should send a different command byte. There
is no way to tell from these files — a live test (toggle each in the app
while logging 8910 writes) would show whether the firmware distinguishes
them. Note the pattern too: command IDs `0x10`–`0x13` with second byte
always `0x01` and third byte `0x0A`/`0x0B` (off/on). `0x0A`/`0x0B` as
off/on is unusual — it looks like an enum (10=off, 11=on) rather than a
boolean.

### 2.9 How the app reads the battery

From `fg3` (BLE manager), `uf3` (connect), `cg3` (handshake), `qf3` (poll
loop), `bb0` (command entry). All **[jadx]** except where noted
(Protocol §5).

1. **Scan** — unfiltered scan, `SCAN_MODE_LOW_LATENCY`. The connect path
   matches by **exact advertised-name equality** (`ve0.java`:
   `jp3.r(name, expectedName)`); a second scan path (`ye0.java`) collects
   name/RSSI/address into a map filtered by a name predicate (predicate not
   traced).
2. **Connect by MAC** — `fg3.f(macAddress)` → `gf0.b(address)` →
   `connectGatt(TRANSPORT_LE)`, then `discoverServices()`.
3. **Handshake** (`cg3`): enable notifications on **8901** → wait 500 ms →
   write **17 × `0xFF`** to 8901 → wait up to 5 s for an 8901 notification
   whose first byte is `0x00`. Failure = `Auth failed: invalid response …`.
4. **Poll loop** (`qf3`, repeats roughly every 1 s — `ec2.F(1)` duration,
   inferred to be 1 second): read **8902** → read **8903** → read **8904** →
   read **8907** → build the state (cells, min, max, `min − max` diff — see
   the §2.4 bug note) → **if fault flag set, also read 8905 → 8906** and
   decode the fault bits → emit the state object (`aa0`). The loop runs
   until disconnect.
5. **Commands** — only after handshake: write 3 bytes to **8910**,
   write-type 2 with response (see §2.8 table).
6. **Notifications** — the app subscribes only to 8901 (handshake
   response). It does **not** subscribe to 8905/8906/8910 notifications; it
   polls by reads. It does not read 8908 at all.

State object fields (`aa0.java`, labels from the app's own debug screen,
`p70.java`): total voltage (V), total current (A), SOC %, SOH %, MOS temp
°C, fault flag (yes/no), fault list, cell-voltage list (mV), state enum,
speed km/h, temp extremes (°C pair), cell count, BMS status code, cell
min/max (mV), voltage diff (mV, sign-bugged).

### 2.10 Battery fields — summary table

| Field | Source | Bytes / decode | Confidence |
|---|---|---|---|
| Pack voltage | 8902 [1:3] | u16 BE /100 → V | confirmed |
| Pack current | 8902 [3:5] | i16 BE /100 → A (sign convention unresolved) | confirmed (sign: guess) |
| SOC | 8902 [5] | u8 → % | confirmed |
| SOH | 8902 [6] | u8 → % | confirmed (meaning of 0: likely "not reported") |
| Speed | 8902 [7] | u8 → km/h | confirmed |
| MOS temperature | 8902 [9] | °C | confirmed |
| Temp extremes | 8902 [10], [11] | °C pair (min/max order unresolved) | confirmed |
| Cell count | 8902 [13] | u8 | confirmed |
| BMS status | 8902 [14] | code 0–10 (0=Normal … 10=Balancing) | confirmed |
| Fault flag | 8902 [15] | ==1 → fault present | confirmed [bytecode] |
| State (Moving/Static/Storage/Sleep…) | 8902 [0] | enum 0–4 | confirmed |
| Cell voltages 1–10 | 8903 | 10× u16 BE mV, skip 0xFFFF | confirmed |
| Cell voltages 11–20 | 8904 | 10× u16 BE mV, skip 0xFFFF | confirmed |
| Cell voltages 21–30 | 8907 | 10× u16 BE mV (all 0xFFFF on this pack) | confirmed |
| Cell min / max / spread | derived from 8903+8904+8907 | min, max; stored diff = min−max (bug) | confirmed [bytecode] |
| Faults (19 codes) | 8905 [1][2], 8906 [5][6] | bitfields, read only when fault flag set | likely (never exercised live) |
| Unknown bytes | 8902 [8], [12] | never read by the app | confirmed (unknown) |
| Unknown tail | 8902 [16:19] | never read by the app | confirmed (unknown) |
| Unknown register | 8908 (5 B) | byte 0 varies; never read by app | confirmed (unknown; cycle-count guess) |
| Unknown counters | 8905 [0], 8906 [0] | never read by the app | confirmed (unknown) |
| Model / firmware | 0x2A24 / 0x2A28 | ASCII `BR1601A` / `Ver1.0.0_250221` | confirmed |
| Serial / name | 0x2A00 / advertisement | `BTD07304512…` (25 chars; GATT read truncates to 20) | confirmed |
| Power switch / discharge MOS | 8910 write | `12 01 0B` on / `12 01 0A` off | confirmed |
| Charge MOS | 8910 write | `11 01 0B` / `11 01 0A` | confirmed |
| Buzzer | 8910 write | `13 01 0B` / `13 01 0A` | confirmed |
| Sleep | 8910 write | `10 01 0A` (no caller found) | confirmed (existence); use: unknown |
| Auth | 8901 write + notify | write 17× `0xFF`, expect reply starting `0x00` | confirmed |

### 2.11 Nordic UART verdict

**Present on the device, never used by the app (confirmed, Protocol §4).**

- The strings `6e40` / `nordic` / `UART` do not appear anywhere in either
  DEX file (`strings` on `classes.dex` + `classes2.dex`).
- The app's BLE layer (`gf0`, `of3`) references only the 0x8900 service.
  There is no UART UUID constant, no UART read/write, no Fardriver-style
  frame (`AA …`, `0xE2`/`0xE8`/`0xEE`/`0xF4`) anywhere in the decompiled
  code.
- Conclusion: this is a **battery BMS module that happens to expose the
  Nordic UART service** — almost certainly the same BLE module/firmware
  family as the Fardriver controller modules (which use the identical UART
  UUIDs), with the UART left unconnected. Swap Assistant reads the battery
  **exclusively** via the 0x8900 service. The UART is vestigial here; do not
  expect Fardriver frames from it unless the firmware is proven otherwise
  by a live capture.

---

## 3. Code findings

Sources: `code/README.md`, Protocol §5 and §9.

### 3.1 Working code delivered (`code/`)

| File | What it is |
|---|---|
| `BatteryProtocol.kt` | Pure, dependency-free Kotlin parser: 8902 pack status, 8903/8904/8907 cells, 8905/8906 fault decode, 8910 command builders, 8901 auth payload. No Android imports — drop it into any Kotlin/JVM project. |
| `battery_protocol.py` | Executable mirror of the Kotlin parser (same logic, same constants). |
| `test_battery_protocol.py` | Tests for the Python mirror, using the exact sniffing-record bytes. (Test vectors come from the separately documented sniffing records; the vectors themselves are not reproduced in this report.) |
| `SwapBatteryBleClient.kt` | Android BLE client sketch: scan by exact name, `TRANSPORT_LE` connect, 8901 handshake (500 ms wait, 5 s timeout), ~1 s poll loop (8902→8903→8904→8907, +8905/8906 only on fault), 8910 writes (write-type 2, WITH response), serialized GATT queue. Needs an Android app shell. |
| `code/README.md` | Run instructions, client usage, safety warning, unknowns list. |

Usage (from `code/README.md`):

```kotlin
val client = SwapBatteryBleClient(context,
    onState = { state -> /* pack, cellsMv, faults */ },
    onError = { message -> /* show it */ },
)
client.connectByName("BTD07304512GDHC250706221") // exact name, never a MAC
client.powerSwitch(true)   // discharge MOS on  (12 01 0B)
client.chargeMos(true)     // charge MOS on     (11 01 0B)
client.buzzer(true)        // buzzer on         (13 01 0B)
client.disconnect()
```

Required permissions: `BLUETOOTH_SCAN`, `BLUETOOTH_CONNECT` (+ location on
older Android). The client itself does not request them.

### 3.2 Verification status — what was actually run vs. what is a sketch

- **Executed and passing: the Python mirror — 55/55 tests.** Run with
  `python3 test_battery_protocol.py` (Python 3 only, no dependencies).
  No Kotlin/Java toolchain was available in the VM, so the Kotlin files
  could not be compiled or run there. The Python implementation mirrors
  the Kotlin line-for-line (same offsets, same big-endian reads, same
  command bytes). If you can compile Kotlin, port the test vectors in
  `test_battery_protocol.py` to a JUnit test for `BatteryProtocol.kt` —
  they are written to transfer 1:1.
- **Sketch, not run on a device: `SwapBatteryBleClient.kt`.** It compiles
  against the Android SDK in principle (no Android SDK was available to
  check it against) and has never connected to a real battery. Treat it as
  a starting point, not a finished client. Two things to double-check when
  wiring it into an app: the `BluetoothGattCallback` overloads for the
  target SDK (the 3-arg `onCharacteristicChanged` is Android 13+), and the
  CCCD write for 8901 notifications. Two queue bugs were found and fixed
  while writing it (a read op that never issued the read; a delayed
  handshake op that stalled the queue).
- **Quirks baked into the code as comments:** spread = `max − min`, NOT
  the app's `min − max` bug; fault flag `== 1`; Power Switch ≡ Discharge
  MOS. Unknowns are marked in code, never guessed (8908, 8902 bytes 16–19,
  current sign, SOH=0, temp order).

### 3.3 Interesting code found while reversing (Protocol §9)

Curated items only. Each: what, where, why. Confirmed vs inferred is
stated per item.

1. **The BLE "auth" is seventeen `0xFF` bytes (confirmed).** `of3.j`
   (`jadx-out/sources/defpackage/of3.java:17-24`) is a 17-byte array filled
   with `-1`, written to 8901; success is any reply starting with `0x00`
   (`cg3.java`). No secret, no challenge, no crypto. Anyone who can open a
   BLE connection can authenticate. This is the weakest link in the battery
   protocol.
2. **Power Switch and Discharge MOS send identical bytes (confirmed,
   [bytecode]).** `Lfg3;->c` loads const `18` (`0x12`) for both `ly5`
   (SetPowerSwitch) and `ky5` (DischargeMos). Either the firmware aliases
   them, or the app has a copy-paste bug and one toggle is dead. A live
   capture toggling each would settle it.
3. **Cell-spread sign bug (confirmed, [bytecode]).** The stored "voltage
   diff" is `min − max` (≤ 0), so the debug screen's "> 100 mV" warning can
   never fire (§2.4).
4. **jadx inverts two conditions in the battery parser (confirmed,
   [bytecode]).** The decompile shows the fault flag as `byte[15] != 1`
   and the 8905/8906 reads as gated on `!fault`; the bytecode shows the
   opposite in both cases: fault = (`byte[15] == 1`), and the fault
   registers are read only when fault is set. Lesson: do not trust the
   `qf3` decompile without checking the Dalvik.
5. **A full hidden debug battery screen ships in the release build
   (confirmed).** `p70.java` + `qn6.c` render total voltage/current, SOC,
   SOH, MOS temp, state, speed, BMS status code, cell count, temp/voltage
   extremes, voltage diff, fault flag, and every cell voltage (formatted
   `%02d:%d`, grouped in 4s) — reachable through a navigation destination
   (`zw.java:487`, case 19). The exact user-facing entry point (tap
   sequence / debug menu) was not traced.
6. **A 0x8909 UUID is defined and thrown away (confirmed).** `of3.java`
   static init calls `a("8909")` and discards the result; no 0x8909
   characteristic exists on the device. Dead code from a removed
   characteristic.
7. **0x8908 exists on the device but the app never reads it (confirmed).**
   A live characteristic with varying data (§2.6) is completely ignored by
   the app — the most likely place new information is hiding.
8. **Two Google API keys are embedded in the DEX strings (confirmed,
   values withheld).** `strings` on `classes.dex`/`classes2.dex` finds two
   `AIza…` keys; one is used as `X-Goog-Api-Key` by the Maps stack
   (`pc2.java:551-556`). They are not reproduced here.
   Rotating/least-privilege-restricting them is worth doing.
9. **No anti-tamper / root detection in app code (likely).** Greps for
   RootBeer/SafetyNet/Frida/Xposed/Magisk/`/system/bin/su` hit only
   Material/HMS library false positives. No emulator or debugger checks
   were found in the app's own classes.
10. **Huawei's network stack is bundled alongside Google Maps (confirmed
    presence, role inferred).** `com.huawei.hms.network.embedded` (Huawei
    Network Kit) and HMS Scan Kit ship in the APK; the Retrofit services
    use it as the HTTP layer. Unusual for an app that also uses Google Maps
    — likely a build-flavour leftover (the metadata string
    `app_prodHinergiRelease` appears in every service).
11. **Fault strings are Chinese in an Indonesian/English app (confirmed).**
    The `z90` fault enum descriptions are Chinese (充电过流, 短路保护, …)
    — the BMS fault vocabulary comes straight from the Chinese vendor SDK,
    untranslated.
12. **Motorcycle remote start/lock via server (confirmed).**
    `manage/control/start` and `manage/control/lock` (`yd2.java`) — the
    operator app can start and lock bikes remotely. Worth knowing for the
    threat model: a compromised operator token can move bikes, not just read
    batteries.
13. **BLE logging goes through a tree array that starts empty (likely a
    no-op in release).** All BLE log calls (`"BLE Notification: <uuid> ->
    <bytes>"`, `"Handshake: …"`) funnel through `g47.a(...)` iterating
    `as7.b`, which is initialised as an empty array (`as7.java`). Whether
    anything ever plants a tree was not traced — in the default state these
    logs go nowhere.
14. **Scan matches by exact name equality (confirmed).** `ve0.java`: the
    connect path only fires when the advertised name equals the expected
    name exactly — no prefix matching, no service-UUID filter. The app must
    already know the battery's full name to connect.
15. **The `Sleep` BLE command exists but has no caller (confirmed).**
    `my5` ("Sleep", `10 01 0A`) is defined in `fg3.c` but no UI or service
    code was found constructing it. Possibly dead code, possibly triggered
    from a path jadx failed to decompile.

---

## 4. Server-side protocol findings

Sources: Protocol §7–§8. The battery is also managed through the **cloud
REST API** — the operator-facing side of the same system. No MQTT broker,
no `wss://` endpoint, and no second BLE device type were found anywhere in
the APK (case-insensitive grep over all 11,494 decompiled files).

### 4.1 Base URLs and auth

- **Base URLs** (DEX strings): `https://s-swap-manage-api.hinergi.com/`
  (main management API) and
  `https://s-ebike-manage-api.hiswapgo.com/ebmanage/`.
- **Auth**: phone + SMS code login (`manage/user/loginCode/{phone}` in
  `AccountService`); `LoginDto` carries a `token`, `appAuth` map, city
  list, channel QR code, merchant code. A persistent-cookie-jar library
  (`com.franmontiel/persistentcookiejar`) is bundled, so sessions survive
  restarts.

### 4.2 Battery service endpoints

Battery service (`defpackage/cb0.java`, Retrofit interface):

| Operation | Path |
|---|---|
| List batteries | `manage/battery/list` |
| Battery detail | `manage/battery/detail/{sn}` |
| Battery logs | `manage/batteryLog/list` |
| Battery alarms | `manage/batteryAlarm/list` |
| Alarm codes | `manage/batteryAlarm/code/list` |

**Server-side remote battery control** (`cb0.java`) — mirrors of the BLE
commands, executed by the server instead of over BLE (all POST,
`Map<String, Object>` params):

- `manage/battery/control/restart`
- `manage/battery/control/setMos`
- `manage/battery/control/setBuzzer`

**Operator battery ops**
(`com/haitai/swapop/data/source/remote/api/OpService.java`):

- `manage/op/battery/bind`, `manage/op/battery/unbind`
- `manage/op/battery/exchange` — the swap itself, server-side
- `manage/op/battery/batteryLife`, `manage/op/battery/batteryFault`
- `manage/op/battery/usedSet` (set battery type)

### 4.3 Cabinet / swap-station protocol — server-side only

**There is no cabinet BLE protocol in these files. The cabinet side is
server-side only (confirmed).**

No BLE service, characteristic, scan, or frame for a cabinet exists anywhere
in the APK: searches for `cabinet`, `station`, `slot`, `bay`, `locker`,
`door`, `swap`, `check-in`, `check-out`, `kabinet`, `stasiun`, `tukar`,
`kunci`, `pintu` find only REST DTOs and UI strings. All cabinet
interaction goes through the management API at
`https://s-swap-manage-api.hinergi.com/`.

**Cabinet REST API**
(`com/haitai/swapop/data/source/remote/api/CabinetService.java`, Retrofit;
`ic5` = POST, `l43` = GET):

| Operation | Method + path | Request body |
|---|---|---|
| List cabinets | POST `manage/cabinet/list` | `CabinetListReq` |
| Cabinet detail | GET `manage/cabinet/detail/{sn}` | sn |
| Home-page cabinet list | POST `manage/cabinet/homepage/list` | `HomeCabinetListReq` |
| Cabinet statistics / kanban | POST `manage/cabinet/statistics` | – |
| Operation logs | POST `manage/cabinet/opList` | `OperationLogsReq` |
| **Swap operation (open a slot for a swap)** | POST `manage/cabinet/control/set/swap` | `CabinetSwapOpReq{id, doorId, plat, type, des}` |
| **Device operation (generic cabinet command)** | POST `manage/cabinet/control/set/base` | `CabinetDeviceOpReq{id, plat, type, value}` |
| **Open all doors** | POST `manage/cabinet/control/open/all` | `CabinetOpenAllDoorReq{id, longitude, latitude, plat, des}` |
| Bind / unbind / get camera | POST `manage/cabinet/bindCamera`, `manage/cabinet/unbindCamera`; GET `manage/cabinet/boundCamera/{cabinetId}` | camera DTOs |
| Flow orders (inbound/outbound) | POST `manage/cabinetFlowOrder/create`, `/list`, `/cancel`; GET `/detail/{id}`; POST `/inbound`, `/outbound` | `CabinetFlowOrder*` DTOs |
| Sign orders | POST `manage/cabinetSignOrder/list`, `/sign`, `/shortageSign`; GET `/detail/{id}` | `CabinetSignOrder*` DTOs |

**Cabinet model** (`CabinetDto.java`): `{id, sn, name, merchantName, status,
address, lonLat, doorCount, emptyCount, failedCount, onlineStatus,
threshold, voice, urls, doorList[]}`. Each cabinet has a `doorList` of
`Door` objects (per-slot state). The workspace UI shows cabinet status as
online / offline / fault / disabled (`ui/features/workspace/b.java:159-176`).

**Swap flow as implied by the endpoints (inferred, not a live trace):**
create a cabinet flow order (`cabinetFlowOrder/create`) → submit
outbound/inbound scans (`cabinetFlowOrder/outbound` / `inbound`, with a
scanned battery/code) → sign the order (`cabinetSignOrder/sign`) → the
server drives the cabinet hardware (door open, slot assignment) — the phone
never talks to the cabinet directly. Note that **open-all-doors sends the
operator's GPS coordinates** (`longitude`, `latitude` in the request) —
presumably a proximity check.

**Related operator endpoints:** `manage/station/list`,
`manage/station/save`, `manage/station/batteryList/{id}`,
`manage/station/swapAgent/list`; cabinet on/off-shelf via
`manage/op/cabinet/onshelf` / `offshelf` (`OpService.java`).

**What would reveal the actual cabinet-side protocol:** it is not in this
APK. It would need a capture of the cabinet's own network traffic
(cabinet ↔ server channel — likely MQTT/HTTPS from the cabinet, but that is
a guess), or the server-side code. The APK only shows the operator →
server API.

### 4.4 Motorcycle remote control

(`defpackage/yd2.java`, confirmed): `manage/control/start` and
`manage/control/lock` — the operator app can remotely start and lock bikes
through the server, plus `manage/motorcycle/list` /
`manage/motorcycle/detail/{id}`. Threat-model note: a compromised operator
token can move bikes, not just read batteries.

---

## 5. Open questions / unknowns

1. **8908** — a 5-byte characteristic the app never reads; byte 0 is live
   data that varies between observations, bytes 1–4 are zero. Weak guess:
   cycle count — no evidence. Resolve by reading 8908 on batteries with
   known cycle counts / known states and correlating byte 0, and re-reading
   after a charge cycle.
2. **8902 bytes 16–19** — unknown, never read by the app, and differing
   between observations. As LE u16s or BE u16s they give unrelated values.
   Guess: cycle-count- or capacity-related — no evidence, do not use.
   Resolve by logging 8902 across batteries of different age, capacity and
   state and looking for a correlation.
3. **Current sign** — the sign convention for 8902 pack current is
   unresolved in the code. Usual BMS convention is negative = charging, but
   nothing pins it down — **guess**: charging. Resolve by recording 8902
   during known charging and known discharging.
4. **SOH = 0** — SOH reads 0 in the observations. **Likely** "not reported"
   rather than a real 0 % health — not confirmed. Resolve by finding a
   battery whose SOH is not 0; if none exists, SOH may be unimplemented in
   this firmware.
5. **Temp extreme order** — whether 8902 bytes 10/11 are (min, max) or
   (max, min) is not visible in the decompile. The two values differ by
   only ~1 °C, so it barely matters.
6. **Fault bits never exercised live** — the 8905/8906 bit meanings are
   decompile-derived only. Resolve by triggering a real fault if safe
   (e.g. a controlled over-current / over-temp condition) with the fault
   flag set, and recording 8905/8906 plus 8902 bytes 14–15 during it.
7. **Power Switch vs Discharge MOS ambiguity** — byte-identical commands
   (`12 01 0B`/`0A`). Either the firmware aliases them or the app has a
   copy-paste bug. Resolve by toggling each in the app while logging 8910
   writes and watching whether the firmware distinguishes them.
8. **8901 handshake reply** — success is defined only as a non-empty reply
   starting with `0x00`; the full reply bytes are unknown. Resolve by
   capturing the moment the app connects (17×`0xFF` write to 8901 and the
   notification reply).
9. **8905/8906 byte 0** — unknown counters, never read by the app. Guess:
   equals length−1 — no evidence. Resolve alongside item 2.
10. **Cabinet-side channel** — not obtainable from this APK. Needs a
    capture of cabinet ↔ server traffic, or the cabinet firmware/server
    code.
11. **UART** — proven unused by the app, but not proven dead in firmware.
    Resolve by writing a Fardriver-style frame (or any bytes) to 6e400002
    and watching 6e400003 for a response, and by watching TX during normal
    operation.

---

## 6. Safety / notes

- **The switch commands are real and immediate.** `12 01 0A` (discharge
  MOS / power switch off) **cuts battery output** — the bike loses power.
  `11 01 0A` stops charging. `10 01 0A` puts the BMS to sleep. Only run
  the code in `code/` against **your own battery**, with the bike safe
  (not riding, on a stand, nobody depending on the output). Never send
  commands to a battery you do not own.
- **Auth weakness implication.** The 8901 "auth" has no secret, so anyone
  in BLE range who can open a connection can authenticate and switch the
  battery — including switching it off. Treat BLE access to the battery as
  unauthenticated by design; do not rely on the handshake for any security.
- **Operator-token implication.** A compromised operator token can use the
  server-side battery controls (`setMos`, `restart`) and the motorcycle
  start/lock endpoints, not just read battery data.
- **No secrets included in this report.** The two Google API keys found
  embedded in the APK are mentioned but their values are withheld, as in
  the source report. No tokens, passwords or other credentials appear
  anywhere in this document or in `code/`.
- **What is not in scope here.** Sniffing records are excluded by design
  (see header). Nothing in this report is about any other app; no
  integration guidance is given.

---

## Appendix — evidence index

- APK: Swap Assistant v1.33.0, package `com.hinergi.swap.op`,
  versionCode 58 (~15 MB); decompiled with jadx 1.5.2 into `jadx-out/`
  (11,494 `.java` files, 49 classes with errors); bad-code re-decompile of
  `qf3`, `fg3`, `cg3`, `rf3`, `tf3` in `jadx2/`.
- Key files: `jadx-out/sources/defpackage/of3.java` (UUIDs + 17×FF auth
  payload), `gf0.java` + `xe0.java` (BLE client/callback), `fg3.java`
  (manager, cell parser, command sender), `qf3.java` (poll loop + fault
  bits), `cg3.java` (handshake), `aa0.java` (state object), `nb0.java`
  (state enum), `z90.java` (fault enum), `p70.java` (debug battery screen),
  `ly5/jy5/ky5/iy5/my5.java` (commands), `l80/m80/n80/o80.java` (UI
  toggles), `bb0.java` (command entry), `ve0.java`/`ye0.java` (scan
  callbacks), `com/haitai/swapop/data/source/remote/api/CabinetService.java`,
  `OpService.java`, `defpackage/cb0.java` (battery REST),
  `defpackage/yd2.java` (motorcycle control).
- BLE clone/profile: `btdump/btd07304512szht250825373/ble.json`,
  `peripheral/adv.json`, `manifest.json`.
- Companion documents: `BATTERY-BLE-PROTOCOL.md` (full protocol report),
  `LOG-SNIFFING-RECORDS.md` (sniffing records — excluded from this report
  by request), `README.md` (repo overview), `code/README.md` (working code).
- Working code: `code/BatteryProtocol.kt`, `code/battery_protocol.py`,
  `code/test_battery_protocol.py` (55/55 tests passing),
  `code/SwapBatteryBleClient.kt`.

---

## 5. Deep pass (2026-12-05) — corrections and new findings

Three targeted passes (BLE unknowns, native/UART, full server API), bytecode-verified where it matters. No sniffing session data is included in this section.

### 5.1 Corrections to the first version

1. **Writes are WITH response, not write-without-response (confirmed [bytecode]).** `ff0` uses write-type 2 on both API paths. This applies to the 8901 auth write AND the 8910 commands. The command bytes are unchanged. `SwapBatteryBleClient.kt` now uses `WRITE_TYPE_DEFAULT` for 8910 commands; tests now 63/63.
2. **Voltage extremes are swapped on the debug screen (confirmed [bytecode]) — new bug.** The app's state object holds the minimum cell voltage in `aa0.o` and the maximum in `aa0.p`, but both the state object's labels and the debug screen's Max/Min formatting treat `o` as max. The screen shows the minimum under the "max" label and vice versa. Independent of, and in addition to, the known `min − max` diff bug. The parser does NOT reproduce this bug.
3. **Temp-extreme order resolved as app behaviour (confirmed [bytecode + p70 + strings]).** The app displays 8902 byte 11 as max and byte 10 as min. Whether the *firmware* actually puts max in byte 11 is still unconfirmed. The parser now exposes `tempExtremeMaxC()` / `tempExtremeMinC()` following the app's convention.

### 5.2 BLE unknowns — deeper verdicts

- **8908: still unknown; cycle-count hypothesis now WEAKER.** Exhaustive search: the UUID is built once in `of3` static init and discarded; no parser touches a 5-byte value; no UI displays it; cloud DTOs checked field-by-field — **no cycle-count, capacity, odometer, or SOH field exists for batteries anywhere, BLE or cloud**. No code or DTO anywhere corroborates a cycle counter. Exact capture needed: read 8908 on batteries with known cycle counts from the operator system, the same battery before/after a known number of full cycles, and after a charge session.
- **8902 bytes 16–19: still unknown.** Never read by the app (offsets 8, 12, 16–19 are never accessed; the length guard is `>= 16`). No matching constant or field anywhere in the APK. The all-zero reading on one battery is the strongest constraint: whatever it is can legitimately be zero on a working battery — arguing against a lifetime cumulative counter and towards something session/state-dependent or only populated in some mode. Exact capture needed: repeated 8902 reads on one battery across idle / charging / discharging / post-charge, plus cross-battery comparison against operator cycle/total-Ah figures for the same serials.
- **Current sign: not settled by code, but negative = charging is now LIKELY (circumstantial).** The app never interprets current: the debug screen and log line show it raw with its sign; there is no comparison against 0, no charge/discharge derivation, no alarm threshold, no cloud upload of BLE current (no BLE→cloud telemetry upload exists at all). The only charge/discharge vocabulary is server-side (`BatteryDetailDto.chargeStatus`). Physics narrows it: a negative-current reading was observed on a Static battery at 0 km/h — no load to discharge into — so negative = charging is the only sensible reading. Exact capture needed: 8902 during known charging (SOC rising) and known discharging (SOC falling).
- **SOH: displayed raw, never used; 0 most likely means "not reported" (likely).** Shown only on the debug screen and in the log line. Never uploaded, never thresholded, never used in any derivation. Exact capture needed: any battery whose 8902 byte 6 is non-zero.
- **Fault registers: all 19 bit meanings CONFIRMED as the app's decoding** (jadx2 + bytecode spot-check). They remain **unexercised by live data**. **BLE faults are never sent to the server and never translated into server alarm codes** — the two vocabularies are unrelated (server alarms come from `manage/batteryAlarm/code/list` and `manage/batteryAlarm/list`; `manage/op/battery/batteryFault` has no UI consumer). 8905 bytes 0, 3–7 and 8906 bytes 0–4 are never read.
- **8901 auth reply: exact shape pinned (confirmed [bytecode]).** Any non-empty response whose first byte is `0x00` passes; nothing else is checked. Sequence: collector starts BEFORE notifications are enabled (a stale 8901 notification arriving between enable and the auth write would be accepted — race); enable notifications on 8901 (notifications, not indications) wrapped in its **own 5 s timeout**; delay **500 ms**; write 17 × `0xFF` (write-type 2, no timeout on the write); wait up to **5 s** for the first 8901 notification. Failure: timeout, empty reply, or first byte ≠ 0 — all rethrown, connection state becomes Error. **No retry and no automatic disconnect** — the GATT connection stays up until the user disconnects, the ViewModel is cleared, or the link drops. No user-facing toast/dialog for auth failure. Exact capture needed: live capture of Swap Assistant connecting — the full notification reply bytes.

### 5.3 UART + native — deeper verdicts

- **UART is truly dead *in this app* (confirmed).** No `6e40`/`nordic`/`uart` string in either DEX; word-boundary `fardriver`/`yuanqu` returns nothing (earlier hits were false positives on `foc` in `focus`/`autoFocus`). Only one UUID factory exists, called only with `"8900"`–`"8910"`; every BLE call site passes only those constants. No `DexClassLoader` in app code; `Class.forName` hits are all standard-library/framework probing. **No `System.load` / `loadLibrary` in app code at all.** No classic-Bluetooth back door. **Still unknown:** whether the *battery firmware's* UART does anything — only a live probe settles that.
- **Native libraries: NONE in this APK file — but it is a Play split base APK (confirmed).** Zero `lib/` entries, zero `.so` files in 796 zip entries. Manifest declares `requiredSplitTypes="base__abi,base__density"` and Play Store stamp. The two `loadLibrary` calls in the DEX prove native libs exist in the installed app: `androidx.graphics.path` (Compose graphics) and `scannative` (HMS ScanKit OpenCV — QR/barcode image processing only). Both are library code. A hidden native UART path is not plausible. Remaining check if the ABI split is ever obtained: `strings` on those two `.so` files.
- **Company ID 0x1DA0: NOT a SIG-assigned ID (confirmed — stronger than "unverified").** Checked against the Nordic mirror of the official SIG list (4,076 entries): the code is absent; highest assigned below reserved is 4428. Vendor-private / self-allocated. The manufacturer payload is Haitai-private format, undocumented.
- **BR1601A: no public trace found.** No direct web hit; closest is LiBat's BMS1601 (different product — no evidence of any relation, likely a coincidental name collision). The model string appears nowhere in either DEX — it exists only on the device. **BLE chip identity (Nordic vs Telink vs Realtek vs other) is unknown and not determinable from this APK.** What could identify it: physical module label / FCC ID, teardown photo, or chip-specific GATT behaviour.
- **Anti-tamper / root detection: CONFIRMED absent — stronger than before.** `RootBeer`, `SafetyNet`, `PlayIntegrity`, `Magisk`, `Superuser`, `droidguard`, `TracerPid`, `ptrace`, `isDebuggerConnected`, `/system/bin/su`, `test-keys`, `ro.debuggable`: 0 hits each. `frida`/`xposed` hits are false positives (`FRIDAY`, Material "Exposed Dropdown Menu", ScanKit over/under-exposed). The only emulator check is Huawei network-library code used only for timeout tweaks. No `android:debuggable`. **The app runs unmodified on rooted devices, under Frida, on emulators, and under a debugger, with no detection and no response.** Combined with the 17×`0xFF` BLE auth and token-only server auth, there is no client-side integrity layer anywhere in this build. Still unknown: whether the *server* checks device integrity at login.
- **Manifest facts (decoded with androguard):** `minSdk 32`, `targetSdk 36`, `compileSdk 36`, no `android:debuggable`, `allowBackup="false"`, `extractNativeLibs="false"`, app class `com.haitai.swapop.SwapOpApp`. **Only one exported activity** (`MainActivity`); **zero deep links** (no `VIEW`/`BROWSABLE` filter, no custom scheme/host). Permissions are minimal and BLE-appropriate (12 total). No `BLUETOOTH_ADVERTISE`, no background location, no `REQUEST_INSTALL_PACKAGES`, no SMS/call-log permissions.
- **No app `BuildConfig` class at all (confirmed).** Build flavour `app_prodHinergiRelease` survives only inside Kotlin `@Metadata`.
- **Network security config is debug-overrides only — inert in this release (confirmed).** A *debuggable* build of the same app would trust user-installed MITM certificates.
- **No Firebase / Crashlytics / Sentry / Bugly / Umeng analytics SDK (confirmed).** Present instead: Huawei HiAnalytics inside HMS libraries and Google datatransport plumbing, with no evidence the app itself logs analytics events.
- **AMap (AutoNavi) location stack alongside Google Maps (confirmed).** Manifest service `com.amap.api.location.APSService`, `<queries>` lists 12 map packages. AMap API key is empty in the manifest — runtime keying unknown.
- **Assets:** `assets/angle.ms`, `corner.ms`, `detect.ms` are HMS ScanKit ML models (magic `MSL2`), not firmware. `assets/surveyForOp.json` is the "FORM SURVEY - SEWA MILIK HINERGI E-MOTOR" rental-onboarding survey — the operator workflow extends beyond batteries/cabinets into rental onboarding.
- **No feature flags / remote config / A-B testing in app code (confirmed).** Behaviour is compiled in, not server-gated.
- **Crypto in the DEX is TLS-library furniture only (confirmed).** No app-level encryption/hashing/signing of stored data; no `EncryptedSharedPreferences`/MMKV.
- **HMS dynamic-feature loading is present but scoped to Huawei modules (confirmed).** No app code path feeds it an arbitrary dex.
- **WebView/H5 surface is small and known (confirmed).** Only hosts: the two management APIs, `s-native-h5-web.hinergi.com` (privacy + reward-rules pages), `maps.googleapis.com`, plus Google support/privacy URLs and `beian.miit.gov.cn`.
- **Debug battery screens are real Compose navigation destinations with typed routes (confirmed, entry point still untraced).** `BatteryBleInfoRoute(sn=…)` (required serial), `BatteryBleListRoute`; rendered via `qn6.c`. The only referencing app file is a jadx dump-skipped method; no "debug" menu string exists. Likely reachable from a workspace/settings long-press or hidden menu.

### 5.4 Server-side protocol — full surface (deep pass)

- **20 Retrofit service interfaces, 131 methods, 128 distinct paths.** Annotation mapping bytecode-verified (`ic5`=POST, `l43`=GET, `pf0`=`@Body`, `xi5`=`@Path`, `o06`=`@Query`; also `mo1`=DELETE, `jc5`=PUT, `hc5`=PATCH). Every method returns `Result<T>`.
- **HTTP stack (DI graph, bytecode-verified):** two Retrofit instances — main `https://s-swap-manage-api.hinergi.com/` and ebike `https://s-ebike-manage-api.hiswapgo.com/ebmanage/` — sharing one OkHttpClient, one Moshi (with `BigDecimalAdapter`), and — quirk — **one mutable `Retrofit.Builder` singleton**. Only `jb6` (rental/shop: `shop/ops`, `op/bind`, `rental/reviewList`, `rental/review`) uses the ebike host. OkHttpClient has **one application interceptor (`fv0(3)`)** plus `PersistentCookieJar` (SharedPrefs-backed). **No timeouts set — OkHttp defaults (10 s connect/read/write). No `CertificatePinner`, no custom `TrustManager`, no other interceptors.**
- **Auth: Sa-Token, not Bearer.** Interceptor sets `satoken: <token>` (bare, no `Bearer ` prefix), `Accept-Language` from device locale, `cityId: <id>` when set, `Content-Type: application/json` only on POST. Login: `GET manage/user/loginCode/{phone}` (SMS code) then `POST manage/account/login` with `LoginReq{areaCode, email=null, phone, pwd, merchantCode, type=4}` — **the credential is hashed client-side with plain unsalted MD5 hex** (the only `MessageDigest` use in app code). Whether `$pwd` is a password or the SMS code could not be settled. Token stored as a plain `SharedPreferences` string, plus `appAuth` map and `cityList` as JSON; `pref_key_city_id` = first city in `cityList`. Login states: LOGGING / VALID / INVALID / CHECKING. **No token-refresh endpoint and no refresh logic** — expiry is handled purely by error code; session restore just reuses the stored token. Logout clears token/name/phone/appAuth/city list.
- **Response envelope — wired end-to-end (confirmed).** Every endpoint returns `{code, msg, data}`; Moshi adapter `fr3` unwraps it for `Result<T>` returns: `code == 200` → data; `201/202` → throw `fu7(code, msg)` (forces logout); any other code → `ek0(code, msg)`; missing `code` → error. HTTP status is never inspected. No error-code catalogue exists beyond 200/201/202.
- **Retry / offline: no app-level retry, no offline queue.** Only OkHttp's built-in `RetryAndFollowUpInterceptor`. No `ConnectivityManager` guard on API calls. Pagination: `page` + `limit` in, `records` + `total` out (inconsistently — some DTOs carry `current`/`size` too); `HomeCabinetListReq` is geo-paged instead.
- **Transport: no websocket / MQTT / SSE / long-polling (confirmed absence).** `mqtt`, `paho`, `wss://`, `stomp`, `EventSource`, `socket.io`: 0 hits. `websocket`: 208 hits, all OkHttp/Huawei library internals; zero app classes implement `WebSocketListener` or call `newWebSocket`. Pure request/response REST over HTTPS, plus polling by re-calling list/detail endpoints. The cabinet↔server channel is not in this APK at all.
- **Signing / encryption / pinning: none.** No HMAC, signature header, timestamp/nonce, request-body encryption. The only app-code crypto is the MD5 password hash. No pinning.
- **Swap flow (server-driven door operation — inferred sequence, no live trace):** cabinet detail → `POST manage/cabinet/control/set/swap` (`CabinetSwapOpReq{id, doorId, plat, type, des}`) → server opens the slot → phone polls `cabinet/detail` again. **Which `type`/`plat` values the swap screen sends was not found** (the caller is not traceable; `type` is a free `String`). The parallel generic command `POST manage/cabinet/control/set/base` has known codes — `OPEN="04"`, `DISABLE="06"`, `ENABLE="07"`, `RESTART="200"`, `SET_THRESHOLD="201"`, `SET_VOLUME="202"`; callers: restart `{id, plat=0, type="200", value=null}`, set-volume `{id, plat=0, type="202", value="<int>"}`. By analogy the swap `type` is likely another numeric code string — inferred, not confirmed. `POST manage/cabinet/control/open/all` sends the operator's GPS coordinates (proximity check, inferred).
- **Door states (confirmed from UI code, `om0.java:118–160`):** `boxStatus` 0=idle, 1=recharging, 2=recharged (chips only if `disabledStatus==1`), 5=abnormal; `doorStatus` 0=closed, **anything else including `null` = open** (null trap); `disabledStatus` 0=cabin disabled, 1=enabled; `exchangeable` >0 = exchangeable (only when `batterySn` non-empty); `batteryOnline` 1=online, 2=offline. Cabinet: `threshold` (low-battery SOC threshold, editable via `SET_THRESHOLD="201"`), `voice`, `emptyCount`/`failedCount`/`doorCount`. Kanban: `KanbanDataDto{count, onlineCount, offlineCount, faultCount, disabledCount}`.
- **Cabinet logistics — two parallel order systems, do not conflate:** (A) `CabinetFlowOrder` (cabinet transfer between holders/cities): create → outbound (scan cabinets out) → inbound (scan in, `undeliveredReason`) → detail/list → cancel; `status` is a server int with no client enum. (B) `CabinetSignOrder` (delivery sign-off): list → detail → sign (`signImages`) or `shortageSign` (`shortageReason`); **client enums confirmed:** order `PENDING=1`, `SIGNING=2`, `SIGNED=3`, `SHORTAGE=4`, `CANCELLED=5` (`isActive` = PENDING || SIGNING); per-cabinet detail `PENDING=1`, `SIGNED=2`, `SHORTAGE=3`. (C) Generic asset `FlowOrder` (warehouse movement): deploy → outBound → stockIn → sign → transfer / reportException; `FlowTicketStatus`: `PENDING=1`, `SIGNING=2`, `SIGNED=3`, `ABNORMAL=4`.
- **Battery lifecycle (server):** bind/unbind (`BindBatteryReq{sn, phone, des, type}`), **exchange** (`{sn, oldSn, newSn, phone, type}` — as-decompiled quirk, flag not certain: the Dalvik dump builds `"newSn"` from the same register as `"sn"`, i.e. `newSn == sn` as decompiled; either intentional or an app bug / jadx register mislabelling — do not rely on it without a live capture), remote control `restart`/`setMos`/`setBuzzer` (`{plat, sn, type}`, meanings not defined in the APK), `usedSet` (`{phone, type}`), life/faults/logs/alarms, swap history (`/manage/rentRecord/list`). Battery server states are server ints/strings with no client enum. The server mirrors BLE state as strings (`soc`, `voltageList`, `cfet`/`dfet`; `BatteryLifeDto` all-string time series).
- **Cabinet lifecycle:** onshelf (`OnShelfReq{sn, name, address, lonLat, urls}`) / offshelf (`OffShelfReq{sn, des}`); camera bind/unbind/bound (`CabinetDeviceDto`); site lifecycle (`site/save` → `cabinet/add`/`remove` → `cabinet/status` → `startOperation/{siteId}` / `suspendOperation/{siteId}`). Station save encodes booleans as **1/2, not 0/1** (`status`, `businessStatus`), and joins URL lists with commas — server conventions visible only in bytecode.
- **Motorcycle control:** `manage/control/start` `{sn, start: int}` and `manage/control/lock` `{sn, lock: int}`; which int values the UI passes was not traced. `MotorcycleDto` — `lockState`/`runState` are server strings.
- **Thresholds / validation / timers:** the only numeric threshold in app code is the cabinet low-battery `threshold`. No client-side validation rules for phone/SMS/swap inputs were found. No SMS-resend countdown in the app (only the reward `withdrawCountdown` endpoint). No periodic sync timer for server data (the ~1 s loop is BLE-only). Single multipart endpoint: `/manage/files/upload/multi` → `List<UploadItemDto{name, url}>`.
- **Service inventory (20 total):** AccountService (login/logout, 2), CabinetService (21), OpService (19), cb0 battery (8), yd2 motorcycle+control (4), m57 station (4), y01 charging pile (4), OutletService site (11), gy asset+flow orders (20), i48 user↔motorcycle (4), t48 user admin/late fee/SMS (9), rl1 coupons (4), c55 motorcycle reward withdrawal (5), g93 groups (2), k85 product order (1), OpenCityService (1), pc7 motorcycle-apply survey (4), yf7 swap/rent records (2 overloads), vq2 file upload (1), jb6 rental/shop on the ebike host (4). Endpoint tables with DTO fields are in §4.1 below.

### 5.5 Endpoint tables (deep pass — full server surface)

Notation: `Req → Resp` means request body / path+query params → `Result<Resp>`. Paths are relative to the service's base URL (main host unless noted). File paths are under `jadx-out/sources/` unless stated.

#### AccountService — `com/haitai/swapop/data/source/remote/api/AccountService.java`
| Method | Path | Req → Resp |
|---|---|---|
| POST | `manage/account/login` | `LoginReq{areaCode: int, email: null, phone, pwd: MD5 hex, merchantCode, type: int (=4)}` → `LoginDto{id: Long, token, name, phone, appAuth: Map<String, List<String>>, cityList: List<CityDto{id: long, name}>, channelQrCode, merchantCode}` |
| POST | `manage/account/logout` | — → `Empty` |

#### CabinetService — `com/haitai/swapop/data/source/remote/api/CabinetService.java` (21 methods)
| Method | Path | Req → Resp |
|---|---|---|
| POST | `manage/cabinet/list` | `CabinetListReq{page, limit, sn}` → `CabinetListDto{records: List<CabinetDto>, total: int}` |
| GET | `manage/cabinet/detail/{sn}` | `sn` → `CabinetDto{id: int, sn, name, merchantName, status: Integer, address, lonLat, doorCount: int, emptyCount: Integer, failedCount: Integer, onlineStatus: Integer, threshold: Integer, voice: Integer, urls, doorList: List<Door>}` |
| POST | `manage/cabinet/homepage/list` | `HomeCabinetListReq{batteryVoltage: Integer, latitude: double, longitude: double}` → `List<HomeCabinetListDto>` |
| POST | `manage/cabinet/statistics` | — → `KanbanDataDto{count, disabledCount, faultCount, offlineCount, onlineCount}` |
| POST | `manage/cabinet/opList` | `OperationLogsReq{page, limit, sn}` → `OperationLogsDto{records: List<OpLogDto{des, doorId: int, id: long, opName, plat: int, status: int, time: long, type}>}` |
| POST | `manage/cabinet/control/set/swap` | `CabinetSwapOpReq{id: int, doorId: String, plat: int, type: String, des: String}` → `Empty` |
| POST | `manage/cabinet/control/set/base` | `CabinetDeviceOpReq{id: int, plat: int, type: String, value: String}` → `Empty` |
| POST | `manage/cabinet/control/open/all` | `CabinetOpenAllDoorReq{id: int, longitude: double, latitude: double, plat: int, des: String}` → `Empty` |
| POST | `manage/cabinet/bindCamera` | `CabinetBindCameraDto{cabinetId: long, deviceSn: String, deviceType: int}` → `Empty` |
| POST | `manage/cabinet/unbindCamera` | `CabinetUnbindCameraDto{cabinetId: long, deviceId: long}` → `Empty` |
| GET | `manage/cabinet/boundCamera/{cabinetId}` | `cabinetId: long` → `CabinetDeviceDto{agentId, cabinetId, cabinetSn, cityId, deviceSn, deviceType, id, mid, status, time, updTime}` |
| POST | `manage/cabinetFlowOrder/create` | `CabinetFlowOrderCreateDto{cabinetCount: int, fromCityId: long, fromHolderId: long, fromHolderType: int, logisticsType: Integer, remark, source: Integer, toCityId: long, toHolderId: long, toHolderType: int, transferType: int}` → `Long` (order id) |
| POST | `manage/cabinetFlowOrder/list` | `CabinetFlowOrderListReq{page, limit, status: Integer, listType: Integer, statusList: List<Integer>}` → `CabinetFlowOrderListDto{records, current: Long, size: Long, total: Long}` |
| GET | `manage/cabinetFlowOrder/detail/{id}` | `id: long` → `CabinetFlowOrderDetailPageDto{order: CabinetFlowOrderDto, details: List<CabinetFlowOrderDetailDto>}` |
| POST | `manage/cabinetFlowOrder/cancel` | `IdDto{id: long}` → `Long` |
| POST | `manage/cabinetFlowOrder/outbound` | `CabinetFlowOrderScanReq{id: long, cabinetSnList: List<String>, remark: String}` → `Long` |
| POST | `manage/cabinetFlowOrder/inbound` | `CabinetFlowOrderInboundReq{id: long, cabinetSnList: List<String>, remark: String, undeliveredReason: String}` → `Long` |
| POST | `manage/cabinetSignOrder/list` | `CabinetSignOrderListReq{page, limit, signNo: String, status: Integer, statusList: List<Integer>}` → `CabinetSignOrderListDto{records, current, size, total}` |
| GET | `manage/cabinetSignOrder/detail/{id}` | `id: long` → `CabinetSignOrderDto` |
| POST | `manage/cabinetSignOrder/sign` | `CabinetSignOrderScanDto{id: long, cabinetSnList: List<String>, signImages: String}` → `Long` |
| POST | `manage/cabinetSignOrder/shortageSign` | `CabinetSignOrderShortageDto{id: long, cabinetSnList: List<String>, remark: String, shortageReason: String, signImages: String}` → `Long` |

`Door`: `{doorId: Integer, exchangeable: Integer, disabledStatus: Integer, disabledReason, soc: Integer, doorStatus: Integer, boxStatus: Integer, boxTemp: Integer, batterySn, batteryOnline: Integer, electricCurrent, batteryElectricCurrent, voltage, batteryVoltage, phone}`.

#### OpService — `com/haitai/swapop/data/source/remote/api/OpService.java` (19 methods)
| Method | Path | Req → Resp |
|---|---|---|
| POST | `manage/op/battery/bind` | `BindBatteryReq{sn, phone, des, type: Integer}` → `Empty` |
| POST | `manage/op/battery/unbind` | `BindBatteryReq` → `Empty` |
| POST | `manage/op/battery/exchange` | `Map{sn, oldSn, newSn, phone, type}` → `Empty` |
| POST | `manage/op/battery/batteryLife` | `BatteryInfoReq{id: long, userId: long}` → `List<BatteryLifeDto{ampere, distance, soc, time, voltage}>` (all strings) |
| POST | `manage/op/battery/batteryFault` | `BatteryInfoReq` → `List<BatteryWarnDto{alarmDesc, solution, time: long}>` |
| POST | `manage/op/battery/usedSet` | `SetBatteryTypeReq{phone: String, type: int}` → `Empty` |
| POST | `manage/op/cabinet/onshelf` | `OnShelfReq{sn, name, address, lonLat, urls}` → `Empty` |
| POST | `manage/op/cabinet/offshelf` | `OffShelfReq{sn, des}` → `Empty` |
| POST | `manage/op/personalAsset/list` | `PersonalAssetQueryReq{page, limit, model: String}` → `PersonalAssetsDto{records: List<PersonalAssetDto{sn, model, status: Integer, statusName, holdTime}>}` |
| GET | `manage/op/personalAsset/summary` | — → `PersonalAssetSummaryDto{allCount: Long, lostCount: Long}` |
| GET | `manage/op/personalAsset/operationTypes` | — → `List<PersonalAssetOpTypeDto>` |
| POST | `manage/op/personalAsset/checkScan` | `PersonalAssetScanCheckReq` → `PersonalAssetScanCheckDto{failCount, passCount, totalCount, items: List<{sn, pass: Boolean, code: Integer, message: String}>}` |
| POST | `manage/op/personalAsset/receiveFromOperator` | `PersonalAssetReceiveReq` → `String` |
| POST | `manage/op/personalAsset/receiveFromWarehouse` | `PersonalAssetReceiveReq` → `String` |
| POST | `manage/op/personalAsset/returnToWarehouse` | `PersonalAssetReturnReq` → `String` |
| POST | `manage/op/personalAsset/recordList` | `PersonalAssetRecordQueryReq` → `PersonalAssetRecordsDto{inBatteryCount, outBatteryCount, records: List<PersonalAssetRecordDto{batterySn, direction, directionName, opType, opTypeName, operatorName, relatedName, relatedType, remark, time}>}` |
| POST | `manage/op/personalAsset/returnOrderList` | `PersonalAssetReturnOrderQueryReq` → `PageFlowOrderDto{records: List<FlowOrderDto>}` |
| GET | `manage/op/personalAsset/returnOrderDetail/{id}` | `id: long` → `FlowOrderDetailDto{order: FlowOrderDto, details: List<FlowOrderDetailItemDto>}` |
| POST | `manage/op/personalAsset/cancelReturnOrder` | `IdDto` → `Long` |

#### cb0 battery service — `defpackage/cb0.java` (8 methods)
| Method | Path | Req → Resp |
|---|---|---|
| POST | `manage/battery/list` | `BatteryListReq{page, limit, sn}` → `BatteryListDto{records: List<BatteryDto>}` |
| GET | `manage/battery/detail/{sn}` | `sn` → `BatteryDetailDto{id: long, sn, model, modelId: Long, soc, voltageList: List<String>, chargeStatus, activeStatus, status: int, onlineStatus: Integer, vendorType: Integer, coreNumber, coreTemperature, envTemperature, powerTemperature, cfet, dfet, amount, bindTime: Long, phone, userId: Long, userName, toHolderName, merchantName, lonLat, qrCode, proTime: Long, time: Long, updTime: Long, deleted: int, emeContact, emePhone}` |
| POST | `manage/batteryLog/list` | `BatteryTransactionsReq{page, limit, sn, startTime: Long, endTime: Long, des, opPhone, type: Integer}` → `BatteryTransactionsDto{records: List<BatteryTransactionDto{des, id: Long, model, name, opName, phone, sn, type: Integer, updTime: long}>}` |
| POST | `manage/batteryAlarm/list` | `Map<String,Object>` (keys untraced) → `BatteryAlertsDto{records: List<BatteryAlertDto{alarmCode, alarmFlag: Integer, alarmId, alarmName, alarmTime: Long, devId, time: Long}>}` |
| GET | `manage/batteryAlarm/code/list` | — → `List<BatteryAlarmCodeDto{alarmCode, name}>` |
| POST | `manage/battery/control/restart` | `Map{plat, sn, type}` → `Empty` |
| POST | `manage/battery/control/setMos` | `Map{plat, sn, type}` → `Empty` |
| POST | `manage/battery/control/setBuzzer` | `Map{plat, sn, type}` → `Empty` |

#### yd2 motorcycle + remote control — `defpackage/yd2.java` (4 methods)
| Method | Path | Req → Resp |
|---|---|---|
| POST | `manage/motorcycle/list` | `Map{page, limit, sn}` → `MotorcyclesDto{records: List<MotorcycleDto>, total: Integer}` |
| GET | `manage/motorcycle/detail/{id}` | `id: long` → `MotorcycleDto{accuMileage, bindTimes: Integer, cmid: Long, colorId: Long, controlSn, id: Long, lockState, lonLat, merchantName, mid: Long, modelId: Long, name, onlineStatus: Integer, phone, runState, sn, soc, status: Integer, time: Long, updTime, userId: Long}` |
| POST | `manage/control/start` | `Map{sn, start: Integer}` → `Empty` |
| POST | `manage/control/lock` | `Map{sn, lock: Integer}` → `Empty` |

#### m57 station — `defpackage/m57.java` (4 methods)
| Method | Path | Req → Resp |
|---|---|---|
| POST | `manage/station/list` | `Map<String,Object>` (keys untraced) → `SwapStationsDto{records: List<SwapStationDto{accountId, accountName, accountPhone, address, businessStatus: Integer, fullUrls, id: Long, lonLat, name, sn, status: Integer, warehouseId: Long}>}` |
| GET | `manage/station/batteryList/{id}` | `id: long` → `List<StationBatteryDto{sn, soc, onlineStatus}>` |
| GET | `manage/station/swapAgent/list` | — → `List<SwapAgentDto{id: long, name, phone}>` |
| POST | `manage/station/save` | `Map{id: Long, warehouseId: Long, accountId: long, name, address, status: boolean→1 if true else 2, urls: String (joined with ","), lonLat, businessStatus: boolean→1 if true else 2}` → `Empty` |

#### y01 charging pile — `defpackage/y01.java` (4 methods)
| Method | Path | Req → Resp |
|---|---|---|
| POST | `manage/pile/list` | `Map<String,Object>` → `ChargingPileListDto{records: List<ChargingPileItemDto{address, businessHours, doorCount: Integer, id: Long, lonLat, merchantName, motorcycleCount: Integer, name, onlineStatus: Integer, sn, status: Integer, urls}>}` |
| GET | `manage/pile/detail/{sn}` | `sn` → `ChargingPileDto{address, doorCount, lonLat, motorcycleCount, name, urls}` (all String) |
| POST | `manage/pile/onshelf` | `Map{sn, name, address, lonLat, urls, doorCount, motorcycleCount}` → `Empty` |
| POST | `manage/pile/offshelf` | `Map{sn, des}` → `Empty` |

#### OutletService site — `com/haitai/swapop/data/source/remote/api/OutletService.java` (11 methods)
| Method | Path | Req → Resp |
|---|---|---|
| POST | `manage/site/list` | `OutletListReq{page, limit, cityId: Long, cmid: Long, mid: Long, midList: List<Long>, name, status: Integer}` → `OutletListDto{records: List<OutletDto>, total: Integer}` |
| GET | `manage/site/detail/{id}` | `id: String` → `OutletDto` |
| GET | `manage/site/listByCity` | `?cityId: long` → `List<IdNameDto{id: Long, name}>` |
| GET | `manage/site/payMethod/list` | — → `List<IdNameDto>` |
| POST | `manage/site/save` | `OutletSaveReq{address, cityId: Long, contractEndDate, contractNo, contractStartDate, director, directorPhone, electricityFee: BigDecimal, electricityPayMethod, id: Long, landlordName, lonLat, name, powerAccessImage, rentFee: BigDecimal, rentPayMethod, status: Integer, surroundingImages}` → `Empty` |
| POST | `manage/site/cabinet/add` | `OutletCabinetBindReq{siteId: long, sn}` → `Empty` |
| POST | `manage/site/cabinet/remove` | `OutletCabinetBindReq` → `Empty` |
| GET | `manage/site/cabinet/list/{siteId}` | `siteId: String` → `List<OutletCabinetDto{siteId: Long, sn, status: Integer, onlineStatus: Integer}>` |
| POST | `manage/site/cabinet/status` | `SiteCabinetStatusDto{siteId: long, sn, status: int}` → `Empty` |
| POST | `manage/site/startOperation/{siteId}` | `siteId: long` (path) → `Empty` |
| POST | `manage/site/suspendOperation/{siteId}` | `siteId: long` (path) → `Empty` |

#### gy asset + flow orders — `defpackage/gy.java` (20 methods)
| Method | Path | Req → Resp |
|---|---|---|
| POST | `manage/asset/list` (a) | `AssetQueryDto{page, limit, assetSn, assetType: Integer, cityId: Long, cmid: Long, holderId: Long, holderType: Integer, mid: Long, midList: List<Long>, status: Integer}` → `BatteryAssetPageDto{records: List<BatteryAssetListItemDto>}` |
| POST | `manage/asset/list` (b) | `Map<String,Object>` → `AssetListDto{records: List<AssetDto>}` |
| POST | `manage/asset/flowList` | `Map<String,Object>` → `AssetTransRecordsDto{records: List<AssetTransRecordDto>}` |
| POST | `manage/asset/inbound` | `Map<String,Object>` → `Object` |
| POST | `manage/asset/outbound` | `Map<String,Object>` → `Object` |
| POST | `manage/asset/updateStatus` | `Map<String,Object>` → `Object` |
| GET | `manage/asset/warehouse/dropdown/list` (×2 identical overloads) | — → `List<WarehouseDto{id: Long, name}>` |
| POST | `manage/assetWarehouse/list` | `Map<String,Object>` → `AssetWarehouseListDto{records: List<AssetWarehouseDto>}` |
| GET | `manage/assetWarehouse/listByCity` | `?cityId: long` → `List<IdNameDto>` |
| GET | `manage/assetWarehouse/accountList/{warehouseId}` | `warehouseId: long` → `List<OpsAccountDto{id: long, name, phone}>` |
| GET | `manage/assetWarehouse/account/dropdown/list` | — → `List<OpsAccountDto>` |
| POST | `manage/flowOrder/deploy` | `FlowOrderDeployDto{assetSnList: List<String>, fromWarehouseId: long, toAccountId: long}` → `Long` |
| POST | `manage/flowOrder/list` | `Map<String,Object>` → `PageFlowOrderDto{records: List<FlowOrderDto>}` |
| GET | `manage/flowOrder/detail/{id}` | `id: long` → `FlowOrderDetailDto{order: FlowOrderDto, details: List<FlowOrderDetailItemDto{assetSn, batteryModel, signStatus: Integer, signStatusName}>}` |
| GET | `manage/flowOrder/checkAsset` | `?assetType: int, ?assetSn: String, ?warehouseId: long` → `Object` |
| POST | `manage/flowOrder/outBound` | `FlowOrderOutBoundDto{assetSnList, fromWarehouseId: long, orderType: int, remark}` → `Long` |
| POST | `manage/flowOrder/stockIn` | `FlowOrderStockInDto{assetSnList, orderType: int, remark, warehouseId: long}` → `Long` |
| POST | `manage/flowOrder/sign` | `FlowOrderSignDto{assetSnList, id: long}` → `Long` |
| POST | `manage/flowOrder/transfer` | `FlowOrderTransferDto{assetSnList, fromWarehouseId: long, toWarehouseId: long}` → `Long` |
| POST | `manage/flowOrder/reportException` | `FlowOrderExceptionDto{id: long, remark}` → `Long` |

`FlowOrderDto`: `{id: long, time: Long, updTime: Long, orderNo, mid: Long, orderType: Integer, status: Integer, fromWarehouseId, fromAccountId, toWarehouseId, toAccountId, totalCount: Integer, receivedCount: Integer, remark, fromName, toName, merchantName, orderTypeName, statusName}` — status is a server int + server-supplied `statusName` label; no client-side enum.

#### i48 user↔motorcycle — `defpackage/i48.java` (4 methods, all `Map<String,Object>`)
| Method | Path | Req → Resp |
|---|---|---|
| POST | `manage/userMotorcycle/list` | `{page, limit, sn}` → `MotorUsersDto{records: List<MotorUserDto{batterySn, bindTime: Long, emeIdcard, emeName, emePhone, id: long, idcard, imgs, name, overdueDays: Integer, phone, repayableDays, sn, status: Integer, usedDays: Integer}>}` |
| POST | `manage/userMotorcycle/add` | (map keys untraced) → `Empty` |
| POST | `manage/userMotorcycle/bind` | `{sn, phone, des}` → `Empty` |
| POST | `manage/userMotorcycle/unbind` | `{sn, phone, des}` → `Empty` |

#### t48 user admin / late fee / SMS — `defpackage/t48.java` (9 methods)
| Method | Path | Req → Resp |
|---|---|---|
| GET | `manage/user/loginCode/{phone}` | `phone` (path) → `String` (SMS-send result; exact server semantics not visible in the APK) |
| POST | `manage/user/replacePhone` | `Map{oldPhone, newPhone}` → `Empty` |
| POST | `manage/user/allocateDeposit` | `UserDepositOnlyDto{depositId: long, userId: long}` → `Empty` |
| POST | `manage/user/allocatePackage` | `UserPackageOnlyDto{packageId: long, userId: long, day: int, freeDeposit: Integer}` → `Empty` |
| POST | `manage/user/assignUserBenefits` | — (no body) → `AssignUserBenefitsDto{depositList: List<BenefitDepositItem>, packageList: List<BenefitPackageItem>}` |
| POST | `manage/user/userPackage` | `GetUserPlanAndCouponReq{phone}` → `UserPlanAndCouponDto{agentName, date: Long, daysLeft: Integer, deposit, depositAmount, depositStatus: Integer, electricity, list: List<CouponRecord>, name, realname, snList: List<String>, timesRemain: Integer, userId: Long}` |
| POST | `manage/user/userPackagePage` | `Map<String,Object>` → `PackageOrdersDto{records: List<PackageOrderDto>}` |
| POST | `manage/lateFee/pageList` | `Map<String,Object>` → `LateFeeRecordsDto{records: List<LateFeeRecord>}` |
| POST | `manage/lateFee/clr` | `Map{id, remark}` → `Empty` |

#### rl1 coupons — `defpackage/rl1.java` (4 methods)
| Method | Path | Req → Resp |
|---|---|---|
| POST | `manage/couponRecord/list` | `Map<String,Object>` → `CouponRecordsDto{records: List<CouponRecordDto{discount, endTime: Long, id: Long, status: Integer, statusString, time: Long, typeString}>}` |
| GET | `manage/couponRecord/operateList` | — → `List<CouponDto{id: Long, name}>` |
| POST | `manage/couponRecord/op/send` | `SendCouponReq{id: long, number: String, phone}` → `Empty` |
| POST | `manage/couponRecord/expired` | `Map{des, id}` → `Empty` |

#### c55 motorcycle reward withdrawal — `defpackage/c55.java` (5 methods)
| Method | Path | Req → Resp |
|---|---|---|
| POST | `manage/motorcycleRewardWithdrawal/rewards/list` | `Map` → `RewardTransactionsDto{records: List<RewardTransactionDto{amount, time: Long, typeString}>}` |
| POST | `manage/motorcycleRewardWithdrawal/applyList` | `Map` → `RewardWithdrawRequestsDto{records: List<RewardWithdrawRequestDto>}` |
| GET | `manage/motorcycleRewardWithdrawal/withdrawCountdown` | — → `LatestRewardDto{lastReward, reward, status: Integer, timePeriod}` |
| GET | `manage/motorcycleRewardWithdrawal/cardInfo` | — → `PrefilledWithdrawalBankInfoDto{accountName, bankName, bankNum}` |
| POST | `manage/motorcycleRewardWithdrawal/withdrawal/apply` | `Map` (keys untraced) → `Empty` |

#### g93 groups — `defpackage/g93.java` (2 methods)
| Method | Path | Req → Resp |
|---|---|---|
| POST | `manage/group/joinGroup` | `AddToGroupReq{groupId: long, phone}` → `Empty` |
| GET | `manage/group/opts` | — → `List<GroupDto{id: Long, name}>` |

#### k85 product order — `defpackage/k85.java` (1 method)
| Method | Path | Req → Resp |
|---|---|---|
| POST | `manage/product/order/add` | `Map{amount, areaCode, batterySn, motorcycleSn, phone}` → `Empty` |

#### OpenCityService — `com/haitai/swapop/data/source/remote/api/OpenCityService.java` (1 method)
| Method | Path | Req → Resp |
|---|---|---|
| POST | `manage/openCity/list` | `OpenCityQueryDto{name: String}` → `List<OpenCityDto{cityId: long, id: long, mid: Long, name, status: Integer, deleted: Integer}>` |

#### pc7 motorcycle-apply survey — `defpackage/pc7.java` (4 methods; leading `/` in paths)
| Method | Path | Req → Resp |
|---|---|---|
| GET | `/manage/motorcycleApply/surveyForOp` | — → `SurveyFormDto{content: List<Content>, depositDesc, depositEntryDesc, modelsDesc: List<String>, name, slogan}` |
| GET | `/manage/motorcycleApply/applyUrl` | — → `UserSurveyUrlDto{url}` |
| POST | `/manage/motorcycleApply/inviteeList` | `Map<String,Object>` → `InviteeListDto{page: PageData{records: List<InviteeDto>, total: int}, total: String}` |
| POST | `/manage/motorcycleApply/survey` | `Map<String,String>` → `Empty` |

#### yf7 swap/rent records — `defpackage/yf7.java` (2 overloads, same path)
| Method | Path | Req → Resp |
|---|---|---|
| POST | `/manage/rentRecord/list` (a) | `Map<String,Object>` → `SwapRecordsDto{records: List<SwapRecordItem>, total: int}` |
| POST | `/manage/rentRecord/list` (b) | `SwapRecordReq{page, limit, bid, phone, sn, status: Integer}` → `SwapRecordsDto` |

#### vq2 file upload — `defpackage/vq2.java` (1 method)
| Method | Path | Req → Resp |
|---|---|---|
| POST | `/manage/files/upload/multi` | `@Body MultipartBody` → `List<UploadItemDto{name, url}>` (the only multipart endpoint) |

#### jb6 rental/shop — `defpackage/jb6.java` (**ebike host only**, 4 methods; paths have no `manage/` prefix, so they resolve under `/ebmanage/`)
| Method | Path | Req → Resp |
|---|---|---|
| GET | `shop/ops` | — → `List<RentalStoreDto>` |
| POST | `op/bind` | `Map{orderId, shopId, sn}` → `Empty` |
| POST | `rental/reviewList` | `Map<String,Object>` → `RentalAuthListDto{records: List<RentalAuthDto{id: Long, imgs, opName, phone, remark, shopName, sn, status: Integer, time: Long}>}` |
| POST | `rental/review` | `Map{id, remark, status}` → `Empty` |

### 5.6 Still unknown after the deep pass

1. 8908 byte 0; 8902 bytes 16–19 (captures specified in the protocol report §10).
2. Current sign (live charge/discharge capture); SOH (any battery with 8902 byte 6 ≠ 0).
3. Fault-bit meanings as firmware truth (never live-observed); byte 11 vs 10 = max vs min as firmware truth; 8905[0] / 8906[0] values.
4. Full 8901 auth reply bytes (live connect capture).
5. UART liveness in firmware (live probe: write 6e400002, watch 6e400003).
6. ABI-split contents (`libscannative.so`, `libandroidx.graphics.path.so`).
7. BLE chip/module identity; BR1601A documentation; company ID 0x1DA0's owner.
8. `CabinetSwapOpReq.type` / `plat` values for the swap tap; `plat`/`type` ints in battery control, `BindBatteryReq.type`, `SetBatteryTypeReq.type`, `lock`/`start` ints; `LoginReq.type=4`; whether `$pwd` is a password or the SMS code.
9. Numeric meanings of server-side status ints with no client enum (battery/cabinet/flow-order/motorcycle/outlet/station/pile/rental/package/coupon/reward statuses).
10. Map-body keys for `batteryAlarm/list`, `asset/inbound|outbound|updateStatus`, `userMotorcycle/add`, reward `withdrawal/apply`, `station/list`.
11. Cookie names set by the server; whether the server checks device integrity at login; whether the release build is debuggable.
12. The cabinet↔server channel itself (cabinet firmware / server code) — not in this APK by construction.

---

## 7. Potential sweep (2026-12-05) — every state-changing surface, BLE + server

No live testing was done for this section: no live login,
no live API call, no live BLE connection. Everything below is either
**confirmed in code** (APK bytecode / decompile, or web frontend
bundles) or labelled **unconfirmed (server-side)** where only a live,
authorised test can settle it. Sniffing records remain excluded (see
header). No secret values are reproduced anywhere in this report.

**Scope note — two sources, do not conflate them.** `APK` = present in
Swap Assistant v1.33.0 (`jadx-out/`). `Web` = present only in the
management web frontend's public JS bundles
(`~/workspace/swap-manage-web-inspect/API-MAP.md`, 481 paths in 94
groups) and **absent from the APK** (verified by grep: 0 hits in
`jadx-out/`). A web-only endpoint is real API surface on the same
backend, but the APK never calls it — it is reachable only from the web
app (or by a direct API call with a token). `Auth` below means the
client-side prerequisite as seen in code; whether the **server**
re-checks role/ownership per endpoint is **unconfirmed** in every case
(W-06 in the web findings).

### 7.1 Battery — BLE side: exhaustive characteristic/command inventory

Every `89xx` string occurs exactly once in the DEX, all in `of3`
static init (`of3.java:17-28`): `8900`–`8910` inclusive. There is no
other battery BLE surface in the app. The only BLE write path in app
code is `ff0.java` (two `writeCharacteristic` calls, both write-type 2
— see §5.1). The only command dispatcher is `fg3.c`
(`jadx2/fg3.java:166-230`, decompile): it maps the command object to
bytes and throws `p81` for anything else, so **the BLE command space
is closed — exactly five command types exist, no hidden 0x14+ command
is constructible through this code**.

| # | Item | Where | Channel / auth | What it can do | Confirmed? | Why potential |
|---|---|---|---|---|---|---|
| B-BLE-1 | **Auth — 17× `0xFF` to 8901** | `of3.j`, `cg3` | BLE, no secret | Anyone in range who connects is "authenticated" | confirmed [bytecode] | Weakest link: gates every command below, and it is not a gate at all |
| B-BLE-2 | **Sleep `10 01 0A`** | `my5` → `fg3.c` else-branch | BLE, post-auth | Puts BMS to sleep (wake behaviour unknown) | confirmed (bytes); **no caller** | Reachable only by calling `fg3.c` directly with the `my5.a` singleton — no UI toggle exists (`q80`/`qn6` expose only the four toggles below). Dead code or a hidden trigger; a live probe decides |
| B-BLE-3 | **Charge MOS `11 01 0B/0A`** | `jy5`, `m80.java` toggle → `bb0.a` → `fg3.c` | BLE, post-auth | Enables/disables charging input | confirmed [bytecode] | Can stop a battery charging; off while in a cabinet = a pack that never recharges |
| B-BLE-4 | **Discharge MOS / Power Switch `12 01 0B/0A`** | `ky5` + `ly5`, `n80`/`o80` toggles | BLE, post-auth | **Cuts battery output — bike loses power** | confirmed [bytecode] | Highest-impact BLE primitive. Two UI toggles, one byte sequence (alias or copy-paste bug, §2.8) |
| B-BLE-5 | **Buzzer `13 01 0B/0A`** | `iy5`, `l80.java` toggle | BLE, post-auth | Sounds the pack buzzer | confirmed [bytecode] | Lowest-impact control; the safe first live test of the command path |
| B-BLE-6 | **8902 pack status (read)** | `qf3` poll loop | BLE, post-auth | Full pack state: V/A/SOC/SOH/speed/temps/cell count/BMS status/fault flag | confirmed | Read-only, but the data (SOC, location-adjacent speed/state) is sensitive if exposed |
| B-BLE-7 | **8903/8904/8907 cell voltages (read)** | `fg3.j` | BLE, post-auth | Per-cell mV for up to 30 cells | confirmed | Read-only; cell data reveals pack health/age |
| B-BLE-8 | **8905/8906 fault registers (read+notify)** | `qf3` case 6, only when fault flag set | BLE, post-auth | 19 fault codes as bitfields | confirmed (decoding); never live-observed | Read-only; fault bits are the only in-band fault signal — and they are **never sent to the server** (§5.2) |
| B-BLE-9 | **8908 (read, never read by app)** | `of3` builds + discards UUID | BLE, post-auth | 5 bytes, byte 0 live | confirmed (unknown) | Only unread live data on the device; see §5.2 (cycle-count hypothesis now weak) |
| B-BLE-10 | **8909 (does not exist)** | `of3` builds + discards UUID | — | Nothing — dead code | confirmed | Rules out a hidden 8909 channel in this build |
| B-BLE-11 | **Nordic UART 6e400002/6e400003** | Device GATT only | BLE, no app code | Unknown — app never touches it | confirmed (app side); firmware liveness unknown | Only untested BLE write surface on the device; live probe needed (§5, item 11) |
| B-BLE-12 | **Device Info 0x2A00/2A23/2A24/2A28 (read)** | GATT table | BLE, pre-auth (no auth needed to read) | Name (truncated to 20 B), MAC, model, firmware | confirmed | Fingerprinting before auth: model + firmware + serial are readable by any scanner in range |
| B-BLE-13 | **Command gate — "Device not ready"** | `fg3.c` (`sy5` state check), `bb0.a` ("Not connected to any device") | BLE | Commands rejected unless handshake succeeded | confirmed [jadx] | The only client-side gate on B-BLE-2…5 — and it falls as soon as the trivial auth passes |

**New nuance on Sleep (B-BLE-2).** The dispatcher does handle
`my5`: `if (!jp3.r(ny5Var, my5.a)) throw p81(); bArr = {16, 1, 10}`.
So Sleep is *dispatchable* in code, just *unreachable from the UI* —
the debug screen's `q80` ViewModel exposes `togglePower`,
`toggleChargeMos`, `toggleDischargeMos`, `toggleBuzzer` (`qn6.java`
method references) and no `toggleSleep`, and no other caller of
`bb0.a` with a `my5` was found (callers of `bb0.a`: `l80`/`m80`/
`n80`/`o80` only). A rebuilt client (or a direct call) could send it
without any app change to the firmware path.

### 7.2 Battery — server side: every endpoint that can change or reveal a battery

`Auth` = operator token (`satoken:` header) unless stated. Server-side
role/ownership re-check: **unconfirmed** for all rows.

**In the APK (`cb0.java`, `OpService.java`) — confirmed:**

| # | Endpoint | What it can do | Potential |
|---|---|---|---|
| B-SRV-1 | `POST manage/battery/control/restart` `{plat, sn, type}` | Remote restart of a battery by SN | Reboot a pack remotely; `plat`/`type` meanings unknown — a wrong value's effect is untested |
| B-SRV-2 | `POST manage/battery/control/setMos` `{plat, sn, type}` | Remote MOS on/off by SN — server mirror of B-BLE-3/4 | Same impact as the BLE switch, **without BLE range** — any SN, from anywhere, with a token |
| B-SRV-3 | `POST manage/battery/control/setBuzzer` `{plat, sn, type}` | Remote buzzer by SN | Remote annoyance / signalling; also a liveness probe for the server→battery channel |
| B-SRV-4 | `POST manage/op/battery/bind` / `unbind` (`BindBatteryReq{sn, phone, des, type}`) | Attach/detach a battery to a phone/user | Reassigns ownership linkage; unbind may strand a battery from its rider |
| B-SRV-5 | `POST manage/op/battery/exchange` `{sn, oldSn, newSn, phone, type}` | Records a swap server-side | The swap itself; decompiled quirk `newSn == sn` (§5.4) — if real, exchanges may record the wrong serial |
| B-SRV-6 | `POST manage/op/battery/usedSet` `{phone, type}` | Sets battery type for a user | Changes what the system thinks a rider uses |
| B-SRV-7 | `POST manage/op/battery/batteryLife` / `batteryFault` (`BatteryInfoReq{id, userId}`) | Life time-series + fault list (`BatteryWarnDto{alarmDesc, solution, time}`) | Read-only, but `batteryFault` has **no UI consumer** in the APK — a dead read path; fault data exists server-side and is never shown |
| B-SRV-8 | `POST manage/batteryLog/list`, `manage/batteryAlarm/list`, `GET manage/batteryAlarm/code/list`, `GET manage/battery/detail/{sn}`, `POST manage/battery/list` | Logs, alarms, full detail incl. `lonLat`, `cfet`/`dfet`, `phone`, `userId`, `bindTime` | Read-only; `detail` returns a battery's **location + owner's phone** by SN — sensitive by design, hence the IDOR question (§7.7) |
| B-SRV-9 | `POST manage/op/battery/batteryCellInfo` / `batteryTrajectory` | Per-cell info + GPS trajectory by battery | **Web API map only — 0 hits in the APK.** Trajectory = a battery's movement history. If the server enforces nothing beyond the token, any token can pull any battery's track |

**Web-only battery endpoints (API-MAP `battery` group, 0 hits in the APK) — confirmed present in the web frontend, unconfirmed live:**

| # | Endpoint | What it can do | Potential |
|---|---|---|---|
| B-WEB-1 | `POST /battery/control/setReportServer` | Tells a battery which server to report to | **Redirects a battery's telemetry/reporting** — if accepted, a pack could be pointed at an attacker-controlled endpoint |
| B-WEB-2 | `POST /battery/control/upgrade`, `upgradeRetry`; `GET /batteryVersion/fileList`, `/batteryVersion/upgradeList`; `POST /batteryVersion/upload` | **Firmware upgrade of batteries + firmware file upload** | Highest-impact server surface in this sweep: a malicious or wrong firmware image pushed to packs. Upload path + upgrade trigger in the same API |
| B-WEB-3 | `POST /battery/add`, `/battery/update`, `/battery/delete`, `/battery/import`, `/battery/export`, `/battery/exportOffline`, `/battery/model/save|list|delete`, `/battery/assignWarehouse/import|validate` | Create/edit/delete/import/export battery records and models | Inventory manipulation at scale (bulk import); export = bulk battery data exfil |
| B-WEB-4 | `GET /batteryInteractionLog/list`, `/batteryLog/list`, `/batteryStorage/list` | Interaction + storage logs | Audit trail — also a read path an attacker would use to learn usage patterns |

### 7.3 Cabinet — BLE side: re-verified exhaustive negative

**There is no cabinet BLE. Re-verified for this sweep, with
search evidence (not just the earlier claim):**

- The BLE layer files (`gf0.java`, `fg3.java`, `of3.java`, `cg3.java`,
  `qf3.java`) contain **zero** occurrences of `cabinet` / `Cabinet`.
- No file matching `*cabinet*` / `*station*` / `*door*` / `*swap*`
  in `jadx-out/` references `BluetoothGatt`, `BluetoothAdapter`, or
  any BLE scan/connect call.
- The only UUID factory (`of3.a`) is called only with
  `"8900"`–`"8910"`; the only BLE service the app ever opens is
  0x8900 (battery) plus the device's generic/UART services it never
  uses.
- Conclusion stands: **a cabinet cannot be opened, read, or controlled
  over BLE from this app, or from any code in it.** Any cabinet attack
  surface is server-side (§7.4) or in the cabinet's own firmware /
  network channel, neither of which is in this APK (§5, item 10).

### 7.4 Cabinet — server side: every endpoint that can open or change a cabinet

**In the APK (`CabinetService.java`, `OpService.java`) — confirmed:**

| # | Endpoint | What it can do | Potential |
|---|---|---|---|
| C-SRV-1 | `POST manage/cabinet/control/set/swap` (`CabinetSwapOpReq{id, doorId, plat, type, des}`) | Opens **one slot** for a swap | Opens a physical door. `type`/`plat` values the UI sends were not found — the parameter space is open |
| C-SRV-2 | `POST manage/cabinet/control/set/base` (`CabinetDeviceOpReq{id, plat, type, value}`) — codes `OPEN="04"`, `DISABLE="06"`, `ENABLE="07"`, `RESTART="200"`, `SET_THRESHOLD="201"`, `SET_VOLUME="202"` | Generic cabinet command: open a door, disable/enable a cabinet, restart it, set low-battery threshold, set volume | A small code vocabulary with physical effects: `OPEN` = door, `DISABLE` = cabinet out of service, `RESTART` = reboot, `SET_THRESHOLD` = when packs count as low |
| C-SRV-3 | `POST manage/cabinet/control/open/all` (`CabinetOpenAllDoorReq{id, longitude, latitude, plat, des}`) | Opens **every door** of a cabinet | Highest-impact cabinet primitive — all slots at once. Sends the operator's GPS coordinates (proximity check, inferred — whether the server verifies them is unconfirmed) |
| C-SRV-4 | `POST manage/cabinetFlowOrder/create|list|cancel`, `/outbound`, `/inbound`; `GET /detail/{id}` | Cabinet transfer orders (move cabinets between holders/cities) | Logistics state changes; `status` is a server int with no client enum |
| C-SRV-5 | `POST manage/cabinetSignOrder/list|sign|shortageSign`; `GET /detail/{id}` | Delivery sign-off, incl. shortage claims (`signImages`, `shortageReason`) | Financial/logistics attestation — a false sign-off or shortage claim moves liability |
| C-SRV-6 | `POST manage/cabinet/bindCamera`, `unbindCamera`; `GET manage/cabinet/boundCamera/{cabinetId}` | Bind a camera device to a cabinet | Links surveillance to a cabinet; unbind removes it |
| C-SRV-7 | `POST manage/op/cabinet/onshelf`, `offshelf` | Put a cabinet into / out of service | Availability toggle for a whole cabinet |
| C-SRV-8 | `POST manage/cabinet/list`, `GET manage/cabinet/detail/{sn}`, `POST manage/cabinet/homepage/list`, `/statistics`, `/opList` | List/detail/kanban/operation logs, incl. `doorList[]` with per-door `soc`, `batterySn`, `doorStatus`, `boxStatus`, `lonLat` | Read-only; `detail` exposes every door's battery SN + SOC + location — the inventory an attacker needs before C-SRV-1…3 |
| C-SRV-9 | `POST manage/site/cabinet/add|remove`, `GET manage/site/cabinet/list/{siteId}`, `POST manage/site/cabinet/status`, `manage/site/startOperation| suspendOperation/{siteId}` | Attach/detach cabinets to sites, set status, start/suspend a whole site | Site-level availability control |

**Web-only cabinet endpoints (API-MAP `cabinet` group, 0 hits in the APK for the new ones) — confirmed present in the web frontend, unconfirmed live:**

| # | Endpoint | What it can do | Potential |
|---|---|---|---|
| C-WEB-1 | `POST /cabinet/control/set/threshold/batch`, `/cabinet/control/threshold/targets` | Set low-battery thresholds **in bulk** | Mass threshold change across cabinets — mis-set thresholds change which packs the system treats as swappable |
| C-WEB-2 | `POST /cabinet/signOrder/create`, `/cabinet/signOrder/validate` | Create/validate sign orders from the web | Second sign-order path, beyond the APK's — validation logic lives server-side |
| C-WEB-3 | `POST /cabinet/add`, `/cabinet/import`, `/cabinet/export`, `/cabinet/exportFaultDoors`, `/cabinet/exportReport`, `/cabinet/exportEfficiency`, `/cabinet/disable-state/export`, `/cabinet/model/save|list|delete`, `/cabinet/snList`, `/cabinet/batterySn` | Create/import/export cabinets and models; export fault-door lists and reports | Bulk cabinet data exfil; import = mass cabinet creation |
| C-WEB-4 | `POST /cabinetMerge/pageList|save|update` | Merge cabinet records | Record-merge is a classic integrity risk (two cabinets become one) |
| C-WEB-5 | `GET /cabinetSoc/list`, `/cabinetSoc/export` | Cabinet SOC overview | Fleet SOC in one call |
| C-WEB-6 | `GET /cabinetDoorEvent/list`, `/cabinetInteractionLog/list` | Door-open events + interaction logs per cabinet | Audit trail of every door opening — the log that would show C-SRV-3 abuse |
| C-WEB-7 | `POST /cabinetDevice/add|delete|import|list|update` | Manage cabinet devices (cameras/sensors?) | Device inventory control |
| C-WEB-8 | `GET /cabinet/networkRecommendation/map` | Network/coverage recommendation map | Planning data; low direct impact |

### 7.5 Other potential code — anything that can change state, open something, move money, or control hardware

**In the APK — confirmed:**

| # | Item | Where | What it can do | Potential |
|---|---|---|---|---|
| O-APK-1 | **Motorcycle remote start/lock** `POST manage/control/start {sn, start}`, `manage/control/lock {sn, lock}` | `yd2.java` | Start / lock a bike remotely by SN | A compromised token can move bikes, not just batteries (§3.3 item 12). Int values untraced |
| O-APK-2 | **User↔motorcycle bind/unbind** `manage/userMotorcycle/bind|unbind {sn, phone, des}`, `add`, `list` | `i48.java` | Attach/detach a rider to a bike by phone + SN | Ownership linkage, by phone number — no ownership proof visible client-side |
| O-APK-3 | **User money: deposits & packages** `manage/user/allocateDeposit`, `allocatePackage`, `assignUserBenefits`, `userPackage`, `userPackagePage`; `manage/lateFee/pageList`, `lateFee/clr {id, remark}` | `t48.java` | Allocate deposits/packages to a user, clear late fees | Money movement: clearing a late fee (`clr`) is a financial write by ID + remark |
| O-APK-4 | **Coupons** `manage/couponRecord/op/send {id, number, phone}`, `expired {des, id}` | `rl1.java` | Send a coupon to a phone, expire one | Value issuance by phone number |
| O-APK-5 | **Reward withdrawal** `manage/motorcycleRewardWithdrawal/withdrawal/apply` (map keys untraced), `cardInfo`, `withdrawCountdown`, `rewards/list`, `applyList` | `c55.java` | Apply to withdraw reward money to a bank card (`cardInfo` returns account name/bank/number) | Money-out path; `apply` body keys untraced — the highest-value financial primitive in the APK |
| O-APK-6 | **Product order** `POST manage/product/order/add {amount, areaCode, batterySn, motorcycleSn, phone}` | `k85.java` | Create a paid product order | Money + asset linkage in one call |
| O-APK-7 | **Asset / flow orders** `manage/flowOrder/deploy|outBound|stockIn|sign|transfer|reportException`, `manage/asset/inbound|outbound|updateStatus` | `gy.java` | Move warehouse assets between holders, sign receipts, report exceptions | Supply-chain state; a false sign/receipt moves assets on paper |
| O-APK-8 | **Charging piles** `manage/pile/onshelf|offshelf`, `list`, `detail` | `y01.java` | Put charging piles in/out of service | Infrastructure availability |
| O-APK-9 | **Stations / sites** `manage/station/save` (booleans as 1/2), `manage/site/save|startOperation|suspendOperation` | `m57.java`, `OutletService.java` | Create/edit stations and sites, start/suspend operation | Site-level control; `station/save` conventions only visible in bytecode |
| O-APK-10 | **Rental/shop (ebike host)** `POST op/bind {orderId, shopId, sn}`, `rental/review {id, remark, status}` | `jb6.java` | Bind a rental order to a shop/SN, approve/reject rental reviews | Rental authorisation decision by ID |
| O-APK-11 | **File upload** `POST /manage/files/upload/multi` (multipart) | `vq2.java` | Upload files, returns `{name, url}` | The only file-upload primitive — upload content + returned URLs feed survey images, sign images, etc. |
| O-APK-12 | **LoginReq `toString()` logs the credential hash** | `LoginReq.java:141` (`", pwd=", str3`) | Kotlin data-class `toString()` includes `pwd` (the MD5 hex) | Any log line printing the request leaks the password hash — and MD5 unsalted means a weak password is recoverable from it |
| O-APK-13 | **Hidden debug battery screens** `BatteryBleInfoRoute(sn)`, `BatteryBleListRoute` | `m70.java`, `o70.java`, `x6.java`, `r80.java`, `qn6.c` | Full BLE battery detail in the release build, reachable by typed route | Entry point untraced; a debug surface shipping in release (§3.3 item 5) |
| O-APK-14 | **Camera bind** (APK side) | `CabinetService.java` | See C-SRV-6 | Surveillance linkage |

**Web-only (API-MAP, 0 hits in the APK for the listed paths) — confirmed present in the web frontend, unconfirmed live:**

| # | Item | Where (web) | What it can do | Potential |
|---|---|---|---|---|
| O-WEB-1 | **Admin password change** `POST /account/adminUpdatePwd/{accountId}`, plus `/account/resetPwd`, `/account/updatePwd`, `/account/save`, `/account/delete`, `/account/list` | `account` group (11) | Change **any** operator account's password by ID | Privilege/account takeover if server-side role check is missing (H-2 in the extreme sweep). **Not in the APK at all** — web-only admin surface |
| O-WEB-2 | **Role / permission config** `POST /role/save|update|delete|permissionConfig`, `/role/allMenus`, `/role/list|pageList` | `role` group (7) | Create/edit/delete roles and their permission grants | Self-grant of admin permissions if the server trusts the client (H-3). **Not in the APK** |
| O-WEB-3 | **User primitives by ID** `GET /user/detail/{id}`, `/user/list`, `/user/replacePhone`, `/user/bind|unbind|bindCar|unbindCar|exchangeCar`, `/user/deposit/refund`, `/user/allocate*`, `/user/extensionTime`, `/user/importPackageDays`, `/user/export`, `/user/member/export`, `/user/lost/export`, `/user/abnormal/export`, `/user/packageOrder/export` | `user` group (26) | Read any user by ID, change their phone, rebind their bike/car, refund their deposit, export bulk user data | IDOR surface (H-5) + money (`deposit/refund`) + bulk PII export, all by ID |
| O-WEB-4 | **Motorcycle OTA + config** `POST /motorcycle/ota`, `/motorcycle/config/save|remove`, `/control/ota`, `/control/version/add|delete|update|status|list` | `motorcycle` (16), `control` (11) | **Over-the-air firmware/config for motorcycles** and version management | Vehicle firmware update from the web — parallel to B-WEB-2 for batteries |
| O-WEB-5 | **NFC cards** `POST /nfcCard/bind|unbind|save|delete|update`, `/nfcCard/list`, `/nfcCard/export` | `nfcCard` group (7) | Bind/unbind NFC cards (physical access tokens) | Physical-access credential management |
| O-WEB-6 | **Financial review** `POST /financial/review`, `/financial/order/export`, `/financial/userBill/list`, `/financial/userWithdraw/list` | `financial` group (5) | Review financial orders/withdrawals, export order data | Money-approval path |
| O-WEB-7 | **Forgot-password flow** `POST /forgotPwd`, `/sendForgotPwdSmsCode`, `/account/codeLogin`, `/account/codeLogin/code/send` | `forgotPwd`, `account` groups | Password reset by phone + SMS code | Account recovery = account takeover if SMS code handling is weak (no CAPTCHA / rate limit visible client-side, W-04) |
| O-WEB-8 | **Money-in** `POST /biz/user/amount/add` | `biz` group (1) | Add amount to a user's balance | Direct balance manipulation |
| O-WEB-9 | **Bluetooth swap records** `POST /btSwap/add|del`, `/btSwap/sns`, `/btSwap/cities` | `btSwap` group (4) | Manage Bluetooth-swap records by SN | A second swap-record path, distinct from `rentRecord` |
| O-WEB-10 | **Camera downloads** `POST /camera/addDownLoadTask`, `/camera/getDownloadUrl`, `/camera/getDownloadProcess`, `/camera/listV2`, `/camera/onlineStatus` | `camera` group (13) | Download camera footage by task | Surveillance footage access — **not in the APK** (0 hits for `camera/getDownloadUrl`) |
| O-WEB-11 | **Agent money** `/agentWithdraw`, `/agentCommissionConf`, `/agentProfitRule`, `/agentBill`, `/agentOrder`, `/agentPackage` | API-MAP agent groups | Agent withdrawals, commissions, profit rules | Agent payout surface |
| O-WEB-12 | **Asset applications** `/assetApplication/*` (26 paths: create/review/confirmLease/transferShipment/…) | `assetApplication` group (26) | Full asset-application workflow incl. lease confirmation and shipment transfer | Supply-chain + lease attestation at scale |

### 7.6 Attack chains (in principle only — no live testing)

These chains are **coherence arguments**, not tested exploits. Each
was demonstrated against the localhost mock in
`~/workspace/swap-manage-web-inspect/local-test/` (7/7 chains,
exit 0) and against the local live-protocol server in
`~/workspace/swap-manage-web-inspect/server/` (58/58 tests) — both
synthetic, localhost-only. None was attempted against a live server.

1. **BLE proximity → battery off.** In BLE range, connect → 17×`0xFF`
   auth → `12 01 0A` (B-BLE-4). Prerequisite: physical proximity.
   Impact: a bike loses power. No credential needed at all.
2. **Stolen token → server battery/cabinet control.** A token leaked
   (e.g. the URL leak in the web findings) replays as `satoken:` and
   calls B-SRV-2 / C-SRV-3. Prerequisite: a token. Impact: remote
   battery off / all cabinet doors open, from anywhere.
3. **Low-privilege token → admin endpoints.** If the server does not
   re-check roles, an operator token calls O-WEB-1 (`adminUpdatePwd`)
   or O-WEB-2 (`permissionConfig`) and escalates. Prerequisite:
   any valid low-privilege token. **Status: unconfirmed** — one
   authorised live request (403 vs 200) settles it.
4. **IDOR by ID.** Sequential IDs on O-WEB-3 (`/user/detail/{id}`,
   `/user/deposit/refund`) and B-SRV-8 (`/battery/detail/{sn}`).
   Prerequisite: a token. **Status: unconfirmed** server-side.
5. **Firmware push.** With an admin-capable token, B-WEB-2
   (`/batteryVersion/upload` + `/battery/control/upgrade`) or O-WEB-4
   (`/motorcycle/ota`) pushes firmware to packs/bikes. Prerequisite:
   admin token + a firmware image. **Status: unconfirmed** — the
   upload/upgrade flow's server-side checks were never observed.
6. **Demo-credential entry.** Web finding W-01 (hardcoded demo
   credentials auto-filled via `?isDemo=`) — if the account is valid
   in production, it is a no-prerequisite full login, and chains 2–5
   follow. **Status: unconfirmed live; credential values withheld.**

### 7.7 OWASP mapping (auditor framing)

| OWASP Top 10 (2021) | Where it lands here |
|---|---|
| A01 Broken Access Control | B-SRV-2/3, C-SRV-1…3, O-WEB-1…3 — IDOR by SN/ID, client-side-only role checks (W-06) |
| A02 Cryptographic Failures | Unsalted MD5 passwords; 17×`0xFF` BLE "auth"; tokens in localStorage / URLs |
| A03 Injection | No injection point confirmed in this sweep (no SQLi/XSS sink found in app code; web `v-html` absent) — not a clean bill, just no evidence |
| A04 Insecure Design | BLE auth with no secret; cabinet open-all as a single call; firmware upgrade + upload in one API |
| A05 Security Misconfiguration | Missing security headers (W-05); debug battery screens in release; no CSP |
| A06 Vulnerable Components | Vue 2.7 / Element UI EOL in the web build (W-09) |
| A07 Identification & Authentication Failures | No CAPTCHA/rate limiting visible (W-04); no token refresh; SMS-code login |
| A08 Software & Data Integrity Failures | Firmware upgrade path (B-WEB-2, O-WEB-4) with no integrity evidence in client code; no signing observed |
| A09 Logging & Monitoring Failures | BLE faults never sent to server; `batteryFault` endpoint has no UI consumer; interaction logs exist server-side but were never observed being reviewed |
| A10 SSRF | No SSRF vector found in this sweep |

### 7.8 New unknowns from this sweep (add to §5)

- **U-A.** Whether the server re-checks role/ownership on **any**
  state-changing endpoint (B-SRV-1…9, C-SRV-1…9, O-WEB-1…12).
  Authorised test: one low-privilege token, one admin endpoint, 403
  vs 200.
- **U-B.** `plat`/`type` values for battery control
  (`restart`/`setMos`/`setBuzzer`), cabinet swap, and
  `BindBatteryReq.type` / `SetBatteryTypeReq.type` — the parameter
  space is open and untested.
- **U-C.** Whether `/battery/control/upgrade` + `/batteryVersion/upload`
  (B-WEB-2) and `/motorcycle/ota` (O-WEB-4) verify firmware signatures,
  and who may call them.
- **U-D.** Whether `setReportServer` (B-WEB-1) is honoured by battery
  firmware, and what validation (if any) applies to the target server.
- **U-E.** Whether Sleep (`10 01 0A`) has any trigger at all — UI,
  server, or timer — or is purely dead code reachable only by a direct
  `fg3.c` call.
- **U-F.** The cabinet↔server channel (unchanged from §5, item 10):
  still the biggest unknown — every cabinet command in §7.4 ends at
  the server, and what the server says to the cabinet is not in any
  code examined here.

### 7.9 Negative results (searched, not found)

- No cabinet BLE (evidence in §7.3).
- No battery firmware-upgrade, `setReportServer`, NFC, financial, or
  admin/role endpoints in the APK — all web-only (§7.2, §7.5).
- No `batteryCellInfo` / `batteryTrajectory` in the APK (0 hits) —
  web API map only.
- No camera download, cabinet door-event, or interaction-log endpoints
  in the APK (0 hits each) — web only.
- No injection (SQLi/XSS) sink found in app code in this sweep; no
  SSRF vector found. (Absence of evidence, not proof of absence.)
- No additional BLE command types beyond the five in §7.1 — the
  `fg3.c` dispatcher throws for anything else.

### 7.10 Haitai web deep-dive — battery + cabinet (web frontend, 2026-12-06)

**LOCAL ONLY — not pushed.** These additions are local-only until the
user confirms lifting the internal-only rule for web material. The web
findings report and the extreme sweep stay local in any case; what
follows is the battery + cabinet subset, consolidated here from the
web frontend bundles so §7.2/§7.4 can be read without opening them.

**Source.** Passive analysis only of the public JS bundles served by
`s-swap-manage-web.hinergi.com` (Vue 2 SPA, bundle hash
`1793778266722`, build env `sind` — Indonesia production, 2026-12-05).
Full map: `~/workspace/swap-manage-web-inspect/API-MAP.md` — 481
distinct paths in 94 groups. Same production API as the APK:
`https://s-swap-manage-api.hinergi.com/manage`, same Sa-Token auth
(`satoken:` header), same unsalted-MD5 passwords, same
`{code, msg, data}` envelope with 201/202 force-logout. No login, no
form submission, no crafted request, no live probing was done for any
of this — every live behaviour below is **unconfirmed** and needs an
authorised test. No secret values are reproduced. Sniffing records
remain excluded.

**What §7.10 adds over §7.2/§7.4.** §7.2/§7.4 already list the
headline web-only items (firmware upgrade, `setReportServer`, bulk
threshold, cabinet merge, door-event logs). This section adds the
exact web groups and paths, the endpoints §7.2/§7.4 did not name
(`upgradeRetry`, `assignWarehouse`, `exportOffline`, model dropdowns,
`batteryVersion/fileList|upgradeList`, `cabinet/efficiency`,
`disable-state/export`, `networkRecommendation/map`, `cabinetDevice`,
`cabinetSoc`, fault asset reports), and the auth findings that gate
all of them.

#### 7.10.1 Auth gating — what stands in front of every web battery/cabinet call

| # | Gate | Status |
|---|---|---|
| W-01 | Hardcoded demo credentials auto-filled via a `?isDemo=` URL parameter (`Login.vue` `created()`; router guard sets it from any `?isDemo=<value>`) | Critical, **unconfirmed live**; values withheld. If the account is valid in production it is a no-prerequisite full login, and everything below follows |
| W-02 | Session token in `localStorage`, no CSP; `goMdata()` opens `https://t-data-monitor-web.hiswapgo.com/?token=<live session token>` — token leaked in a URL to a test domain | Confirmed in code |
| W-03 | Passwords sent as unsalted MD5 (login + reset) | Confirmed in code |
| W-04 | No CAPTCHA / no client-visible rate limiting on login, SMS-code send, or forgot-password (client-only 60 s countdown) | Unconfirmed server-side |
| W-06 | Authorisation client-side only in the frontend (`roleOps` in `localStorage`, `hasPermission()` vs a static menu list) | Unconfirmed server-side — the single question behind every row below: does the server re-check role/ownership per endpoint? |
| W-10 | Sensitive session data persisted in `localStorage` (token, full login-response JSON, `roleOps`, merchant code); `GET /refreshToken` defined but never called | Confirmed in code |
| H-2 | `POST /account/adminUpdatePwd/{accountId}` (+ `/account/resetPwd`, `/account/save`, `/account/delete`, `/account/list`) — change **any** operator account's password by ID | Present in code; server-side role check unconfirmed |
| H-3 | `POST /role/save|update|delete|permissionConfig`, `/role/allMenus`, `/role/list|pageList` — role definitions and permission grants editable through the API | Present in code; server-side check unconfirmed |

A token is the only credential the server is seen to check. H-2/H-3
are the escalation primitives: if W-06 holds server-side, a
low-privilege token can change another operator's password or grant
itself admin permissions, and then call any battery/cabinet endpoint
below. The local mock (7/7 chains) and the local live-protocol server
(58/58 tests) demonstrate these chains in principle only, on
synthetic data, localhost-only.

#### 7.10.2 Battery on the Haitai web

Web groups (API-MAP): `battery` (19 paths), `batteryAlarm` (2),
`batteryInteractionLog` (1), `batteryLog` (1), `batteryStorage` (1),
`batteryVersion` (3), plus `op/battery` cell/trajectory and
`asset/battery/export`. APK hits: 0 for every path in this section
except the control/read endpoints already in §7.2 (B-SRV-1…9).

| # | Item | Endpoints (web, `/manage` prefix) | What it can do | Confirmed? |
|---|---|---|---|---|
| WB-1 | **Firmware upgrade** | `POST /battery/control/upgrade`, `/battery/control/upgradeRetry`; `POST /batteryVersion/upload?name=`; `GET /batteryVersion/fileList`, `/batteryVersion/upgradeList` | Upload a firmware file, then trigger (and retry) an upgrade of batteries. Upload path + upgrade trigger in the same API | Present in code; signature verification, who may call it, and what the firmware must be are **unconfirmed** (U-C) |
| WB-2 | **`setReportServer`** | `POST /battery/control/setReportServer` | Tell a battery which server to report to | Present in code; whether firmware honours it, and what validation applies to the target, **unconfirmed** (U-D) |
| WB-3 | **Bulk inventory** | `POST /battery/add`, `/battery/update`, `/battery/delete`, `/battery/import`, `/battery/export`, `/battery/exportOffline`; `POST /battery/assignWarehouse/import`, `/battery/assignWarehouse/validate`; `POST /battery/model/save|list|delete`, `GET /battery/model/dropdown/list` | Create/edit/delete/import/export battery records and models at scale; assign packs to warehouses (import + a separate validate step); export works offline too | Present in code; server-side checks unconfirmed. Export = bulk battery data exfil (H-4) |
| WB-4 | **Cell info + trajectory** | `POST /op/battery/batteryCellInfo`, `/op/battery/batteryTrajectory` | Per-cell info and GPS movement history for a battery by SN/ID | Present in code (web API map only, 0 APK hits); trajectory = a battery's track — sensitive by design |
| WB-5 | **Logs + alarms** | `POST /batteryLog/list`, `/batteryAlarm/list`, `GET /batteryAlarm/code/list`, `GET /batteryInteractionLog/list`, `GET /batteryStorage/list`, `GET /fault/asset/report/battery` | Battery logs, alarm lists + alarm-code catalogue, interaction logs, storage lists, fault asset report | Present in code; the audit trail that would show WB-1…WB-3 abuse — and a read path for learning usage patterns |
| WB-6 | **Control + read (shared with §7.2)** | `POST /battery/control/restart`, `/battery/control/setMos`, `/battery/control/setBuzzer`; `GET /battery/detail/{sn}`, `POST /battery/list` | Remote restart / MOS / buzzer by SN; full detail incl. `lonLat`, `cfet`/`dfet`, `phone`, `userId` | Present in code (also in APK, B-SRV-1…3, B-SRV-8); `detail` returns location + owner's phone by SN |

New detail vs §7.2: `upgradeRetry`, `/batteryVersion/upload?name=`
(query-string name), `fileList`/`upgradeList` as separate reads,
`assignWarehouse/import` + `validate`, `exportOffline`, model
dropdown list, `asset/battery/export`, and the fault asset report.

#### 7.10.3 Cabinet on the Haitai web

Web groups (API-MAP): `cabinet` (25 paths), `cabinetDevice` (5),
`cabinetDoorEvent` (1), `cabinetInteractionLog` (1), `cabinetMerge`
(3), `cabinetSoc` (2), plus `op/cabinet` onshelf/offshelf,
`site/cabinet`, `home/cabinetStatistics`, `fault/asset/report/cabinet`.
APK hits: 0 for every path in this section except the control/read
endpoints already in §7.4 (C-SRV-1…9).

| # | Item | Endpoints (web, `/manage` prefix) | What it can do | Confirmed? |
|---|---|---|---|---|
| WC-1 | **Bulk threshold set** | `POST /cabinet/control/set/threshold/batch`, `/cabinet/control/threshold/targets` | Set low-battery thresholds **in bulk** across cabinets | Present in code; mis-set thresholds change which packs the system treats as swappable |
| WC-2 | **Sign-order create/validate** | `POST /cabinet/signOrder/create`, `/cabinet/signOrder/validate` | Create and validate delivery sign orders from the web (second sign-order path beyond the APK's flow/sign orders, §7.4 C-SRV-4/5) | Present in code; validation logic lives server-side |
| WC-3 | **Cabinet merge** | `POST /cabinetMerge/pageList|save|update` | Merge cabinet records — two cabinets become one | Present in code; record-merge is a classic integrity risk |
| WC-4 | **SOC + exports** | `GET /cabinetSoc/list`, `/cabinetSoc/export`; `POST /cabinet/export`, `/cabinet/exportReport`, `/cabinet/exportEfficiency`, `/cabinet/exportFaultDoors`, `/cabinet/disable-state/export`, `GET /cabinet/efficiency` | Fleet SOC in one call; export cabinets, reports, efficiency, fault-door lists, disabled-state lists | Present in code; bulk cabinet data exfil (H-4) |
| WC-5 | **Door-event + interaction logs** | `GET /cabinetDoorEvent/list`, `/cabinetInteractionLog/list` | Door-open events + interaction logs per cabinet | Present in code; the audit trail that would show open-all abuse (C-SRV-3) |
| WC-6 | **Cabinet-device management** | `POST /cabinetDevice/add|delete|import|list|update`; `POST /cabinet/model/save|list|delete`, `GET /cabinet/model/dropdown/list`; `GET /cabinet/snList`, `/cabinet/batterySn`; `GET /cabinet/networkRecommendation/map`, `/cabinet/homepage/list`, `/cabinet/opList` | Manage cabinet devices (cameras/sensors), models, SN lists, battery-in-cabinet lookup, network/coverage recommendation map, kanban + operation logs | Present in code |
| WC-7 | **Onshelf / offshelf** | `POST /op/cabinet/onshelf`, `/op/cabinet/offshelf` | Put a cabinet into / out of service | Present in code (also in APK, §7.4 C-SRV-7); availability toggle for a whole cabinet |
| WC-8 | **Site + statistics** | `POST /site/cabinet/add|remove`, `GET /site/cabinet/list/{siteId}`, `POST /site/cabinet/status`; `GET /home/cabinetStatistics`, `/fault/asset/report/cabinet` | Attach/detach cabinets to sites, site-level status, fleet cabinet statistics, fault asset report | Present in code (site paths also in APK, §7.4 C-SRV-9) |

New detail vs §7.4: `threshold/targets`, `cabinet/efficiency`,
`disable-state/export`, `networkRecommendation/map`, `snList`,
`batterySn`, `cabinetDevice` as its own group, and the fault asset
report for cabinets.

#### 7.10.4 What gates web battery + cabinet (summary)

Every endpoint in §7.10.2/§7.10.3 takes the same `satoken:` header
and is gated, in the frontend, only by W-06 (client-side `roleOps`)
plus H-2/H-3 (admin password / role config). There is no separate
per-endpoint auth visible in the web code. So the live question for
the whole web battery + cabinet surface is one question, already
recorded as U-A: **does the server re-check role/ownership per
endpoint?** One authorised live request — a low-privilege token
calling an admin endpoint and observing 403 vs 200 — settles it for
the endpoint tested, not for all of them. Until then, every web
battery/cabinet row above is "present in code, live enforcement
unconfirmed". The cabinet↔server channel itself remains unknown
(U-F): every cabinet command in §7.4/§7.10.3 ends at the server, and
what the server says to the cabinet is in no code examined here.
