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
   write-without-response: Sleep `10 01 0A`, Charge MOS `11 01 0B`/`0A`,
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

All battery commands are 3-byte **write-without-response** (write type 2,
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
   write-without-response (see §2.8 table).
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
| `SwapBatteryBleClient.kt` | Android BLE client sketch: scan by exact name, `TRANSPORT_LE` connect, 8901 handshake (500 ms wait, 5 s timeout), ~1 s poll loop (8902→8903→8904→8907, +8905/8906 only on fault), 8910 write-without-response, serialized GATT queue. Needs an Android app shell. |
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
