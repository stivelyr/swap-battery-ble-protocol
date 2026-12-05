# Swap Assistant — Battery BLE Protocol (reverse engineering)

**Scope:** standalone protocol report for the battery in Reuben's Swap Assistant system.
**Not** related to any other app — no integration section, no cross-references to other projects.

**Inputs**
- `Swap_Assistant_P_com.hinergi.swap.op_V_v1.33.0_20_ehua.apk` — package `com.hinergi.swap.op`, v1.33.0, versionCode 58, ~15 MB. Decompiled with jadx 1.5.2 into `jadx-out/` (11,494 `.java` files, 49 classes with errors). App code is `com/haitai/swapop` (Haitai = vendor/OEM); BLE + battery logic lives in obfuscated `defpackage` classes.
- `btdump/btd07304512szht250825373/` — BLE clone/profile of device `BTD07304512SZHT250825373` (`ble.json`, `peripheral/adv.json`, `manifest.json`).
- nRF Connect logs in `~/workspace/user/files/` — **example / sniffing records only,
  analysed separately in [`LOG-SNIFFING-RECORDS.md`](LOG-SNIFFING-RECORDS.md)**:
  `Log_2026-08-31_15_51_10_11_s29k.txt` + `Log_2026-08-31_15_51_22_13_bu8b.txt`
  (byte-identical to each other), `Log1_15_bobe.txt` … `Log6_18_nb8w.txt`.
  Only 2 distinct sessions exist in the 8 files; all per-log timelines, raw hex
  and decoded session values live in that document, not here.

**Method note:** jadx's decompile of the main battery parser (`qf3`) is flagged "Code decompiled incorrectly" and contains at least two inverted conditions. Where a decode mattered, the raw Dalvik bytecode was checked with androguard (`tools/revenv/`). Anything verified that way is marked **[bytecode]**; anything taken from jadx output only is marked **[jadx]**.

**Confidence labels:** **confirmed** = seen in a log or in bytecode; **likely** = follows from code + consistent log values; **guess** = speculative, labelled as such.

---

## 1. Device identity

| Item | Value | Source |
|---|---|---|
| Advertised name | `BTD07304512` + serial suffix, e.g. `BTD07304512GDHC250706221`, `BTD07304512GDHC250706166`, `BTD07304512SZHT250825373` | logs, `adv.json` |
| Model | `BR1601A` (Device Info 0x2A24) | sniffing records (see `LOG-SNIFFING-RECORDS.md` §4.8) |
| Firmware | `Ver1.0.0_250221` (0x2A28) | sniffing records (see `LOG-SNIFFING-RECORDS.md` §4.8) |
| System ID (0x2A23) | the current MAC, e.g. `5F-E8-01-0E-34-34` | sniffing records (see `LOG-SNIFFING-RECORDS.md` §4.8) |
| Appearance (0x2A01) | `00-00` (Unknown) | sniffing records (see `LOG-SNIFFING-RECORDS.md` §4.8) |

**Name format.** `BTD` + `07304512` (fixed model/batch code, same on all three devices seen) + a 12-char serial (`GDHC250706221`, `GDHC250706166`, `SZHT250825373`). The serial looks like factory code + date (`250706` / `250825`) + sequence.

**MAC rotation (confirmed).** Three different MACs for what is plausibly the same class of device, all sharing the tail `0E:34:34` — full evidence and per-log MACs in `LOG-SNIFFING-RECORDS.md` §5. The top bytes look random (`A0:1D:02`, `5F:E8:01`, `E0:FC:01`) while the low 3 bytes are constant — classic resolvable-random / rotating MAC behaviour, **or** three different physical batteries that happen to share a MAC suffix block. Either way: **do not identify a battery by MAC alone.** Identify by advertised name (`BTD07304512…`, exact match — the app itself matches by exact name, see §6) and/or by the serial in the name. The manufacturer payload also embeds the MAC tail (see below).

**Advertisement decode** (`adv.json` `adv_data_hex`, 41 bytes, interval 250 ms, 1M PHY, connectable, scannable, legacy PDU):

```
02 01 06                                  Flags: LE General Discoverable, BR/EDR not supported
19 09 42 54 44 30 37 33 30 34 35 31 32      Complete Local Name (24 bytes)
      53 5A 48 54 32 35 30 38 32 35 33 73  -> "BTD07304512SZHT250825373"
07 FF A0 1D 02 0E 34 34                   Manufacturer Specific Data
      company ID 0x1DA0 (LE bytes A0 1D), payload: 02 0E 34 34
03 19 00 00                               Appearance: 0x0000 (Unknown)
```

- Company ID `0x1DA0` is not a recognisable SIG-assigned vendor ID for a major brand; treat as vendor-private (unverified — no SIG lookup was done).
- Manufacturer payload byte 0 (`0x02`) is unknown. Bytes 1–3 (`0E 34 34`) are the last 3 bytes of the MAC — so the MAC tail is visible in the advertisement even before connecting.
- The Appearance AD (`00 00`) matches the 0x2A01 read.

**Name-read truncation quirk (confirmed).** Reading Device Name (0x2A00) returns only 20 bytes, `"BTD07304512GDHC25070"`, in both sniffing sessions — the full name is 25 chars. That is the default ATT MTU (23 → 20-byte payload) cutting the read short. Full evidence in `LOG-SNIFFING-RECORDS.md` §5. The app never reads 0x2A00 (it takes the name from the scan result), so it is unaffected — but anyone reading the name over GATT must negotiate a larger MTU or use the advertisement instead.

---

## 2. Full GATT table

From `btdump/…/ble.json` + the sniffing sessions' service discovery (full timelines in `LOG-SNIFFING-RECORDS.md` §2–§3). Properties use BLE numeric values: `2`=Read, `8`=Write, `12`=Write+Write-No-Response, `16`=Notify, `18`=Notify+Read, `24`=Notify+Write.

| Service | Characteristic | UUID (16-bit form) | Properties | CCCD (0x2902) |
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

Notes:
- There is **no 0x8909 characteristic on the device**, although the app defines a UUID constant for it and discards it (see §9, item 6).
- Full 128-bit UUIDs are `0000XXXX-0000-1000-8000-00805f9b34fb` (built in code: `jadx-out/sources/defpackage/of3.java:27-28`).
- nRF Connect subscribed to notifications on 6e400003, 8901, 8905, 8906, 8910 at connect in the sniffing sessions (full timelines in `LOG-SNIFFING-RECORDS.md` §2–§3). The app itself only ever enables notifications on **8901** (see §5).

---

## 3. Per-characteristic byte layouts (0x8900 service)

All multi-byte integers in 0x8902/0x8903/0x8904/0x8907 are **big-endian** — confirmed by the app's parser (`ByteBuffer.order(BIG_ENDIAN)`, `qf3.java` / `fg3.java: j()`) and by the arithmetic: the 20 cell voltages sum to the pack voltage within a few mV (see below). Little-endian gives nonsense (~29 V per cell), so BE is certain.

### 3.1 8902 — pack status (20 bytes, read)

Layout from the app's parser (`jadx2/qf3.java`, verified against Dalvik bytecode — field offsets and the fault-flag polarity are **[bytecode]**):

| Offset | Size | Type | Field | Notes |
|---|---|---|---|---|
| 0 | 1 | u8 | **State** | 0=Moving, 1=Static, 2=Storage, 3=NormalSleep, 4=DeepSleep, else Unknown (`nb0.java`: `"Moving"`, `"Static"`, `"Storage"`, `"NormalSleep"`, `"DeepSleep"`, `"Unknown"`) |
| 1 | 2 | u16 BE | **Pack voltage** | /100 → volts |
| 3 | 2 | i16 BE | **Pack current** | /100 → amps, signed |
| 5 | 1 | u8 | **SOC** | % (0–100) |
| 6 | 1 | u8 | **SOH** | % |
| 7 | 1 | u8 | **Speed** | km/h |
| 8 | 1 | u8 | **Unknown** | never read by the app; `0x00` in both sessions |
| 9 | 1 | u8/i8 | **MOS temperature** | °C |
| 10 | 1 | u8/i8 | **Temp extreme A** | °C |
| 11 | 1 | u8/i8 | **Temp extreme B** | °C |
| 12 | 1 | u8 | **Unknown** | never read by the app; `0x00` in both sessions |
| 13 | 1 | u8 | **Cell count** | |
| 14 | 1 | u8 | **BMS status code** | 0=Normal, 1=Under-voltage, 2=Over-voltage, 3=Discharge over-current, 4=Charge over-current, 5=Short circuit, 6=Low temp, 7=High temp, 8=MOS error, 9=Cell diff, 10=Balancing, else shown as hex (`p70.java:211-281`) |
| 15 | 1 | u8 | **Fault flag** | `== 1` → fault present **[bytecode]**; when set, the app reads 8905/8906 for detail (see §3.5) |
| 16–19 | 4 | — | **Unknown** | never read by the app; see below |

Decoded values (**confirmed**) — full per-session tables with raw hex and
arithmetic live in `LOG-SNIFFING-RECORDS.md` §4.1 (Session A: 79.05 V / 72 %;
Session B: 81.42 V / 77 % / −8.45 A). Summary of the open points:
- **SOH reads 0 in both sessions.** Likely "not reported" rather than a real 0 % health — **likely**, not confirmed.
- **Current sign convention unresolved.** Session 2 shows −8.45 A while Static at 81.42 V / 77 %. The usual BMS convention is negative = charging, but nothing in the code or logs pins the sign down — **guess**: charging. A capture with a known charge/discharge state would settle it.
- **Bytes 16–19 unknown.** Session 1: `56 05 58 05`; session 2: all zero. As LE u16s that is 1366 / 1368; as BE u16s 22021 / 22533. **Guess**: could be cycle-count-related or capacity-related values, but there is no evidence — do not use.
- **Temp A vs B order unresolved.** The debug screen formats them as a pair (`debug_battery_temp_extreme_value`, `p70.java:282`); whether it is (min, max) or (max, min) is not visible in the decompile. Values differ by 1 °C in both sessions, so it barely matters.

### 3.2 8903 — cells 1–10 (20 bytes, read) and 3.3 8904 — cells 11–20 (20 bytes, read)

Both are **10 × u16 BE, millivolts**. Parser: `fg3.j()` (`jadx-out/sources/defpackage/fg3.java`, "Cell voltages" path) wraps the 20 bytes in a big-endian `ByteBuffer`, reads 10 shorts, and **skips any value equal to `0xFFFF`** (absent cell). The app concatenates 8903 + 8904 + 8907 into one cell list.

Decoded (**confirmed**) — full per-session cell tables with raw hex live in
`LOG-SNIFFING-RECORDS.md` §4.2–§4.4, and the sums cross-check the pack
voltage: Session A 39.523 + 39.533 = **79.056 V** vs 79.05 V (Δ 6 mV);
Session B 40.692 + 40.729 = **81.421 V** vs 81.42 V (Δ 1 mV).

Min / max / spread (app computes min via `g61.F0` = minOrNull and max via `g61.G0` = maxOrNull — **[bytecode]** verified by the compare-and-replace loops): Session A 3948 / 3957 mV, spread 9 mV; Session B 4064 / 4076 mV, spread 12 mV. App's stored "voltage diff" is −9 mV / −12 mV (see bug note below).

**Cell-diff sign bug (confirmed, [bytecode]).** The app stores the spread as `min − max` (Dalvik `sub-int v2, v22, v23` where v22=min, v23=max, guarded by `if-lez` on both), so the value is always ≤ 0. The debug screen highlights the diff when it exceeds 100 mV (`p70.java:284`, `i12 > 100`), which can therefore never fire. The intended value is clearly `max − min`. This is a bug in Swap Assistant, not in the battery.

### 3.4 8907 — cells 21–30 (20 bytes, read)

Both sessions: `FF-FF-…-FF` (20 bytes — full lines in `LOG-SNIFFING-RECORDS.md` §4.6). The app reads it as a third cell block and `fg3.j()` skips every `0xFFFF`, so it contributes zero cells. **Likely**: the slot for cells 21–30 on larger packs; unpopulated on this 20-cell pack. The pack reports 20 cells (8902 byte 13), consistent.

### 3.5 8905 — fault register A (8 bytes, read + notify) and 3.6 8906 — fault register B (7 bytes, read + notify)

Both registers are read by the app **only when the 8902 fault flag (byte 15) is set** — **[bytecode]**: `iget-boolean f; if-eqz → jump to emit block`, i.e. fault==false skips the reads, fault==true falls through to read 8905 then 8906. (jadx's decompile inverts this condition; the bytecode is authoritative.) Both logged sessions have fault flag 0, so the app would not have read these — nRF read them manually (full values and timestamps in `LOG-SNIFFING-RECORDS.md` §4.5: 8905 = `07-00-00-00-00-00-00-00`, 8906 = `06-00-00-00-00-00-00` in both sessions).

**8905 layout** (bit tests from `qf3.java` case 6, via `fg3.i(value, bit) = ((value >> bit) & 1) == 1`):

| Offset | Meaning |
|---|---|
| 0 | Unknown, never read by the app. `0x07` in both sessions. (**Guess**: equals length−1, since 8906 byte 0 is `0x06` for a 7-byte value — or a version/count. No evidence.) |
| 1 | bit 2 = Charge over-current · bit 3 = Discharge over-current · bit 4 = Short circuit · bit 5 = Charge high temp · bit 6 = Discharge high temp · bit 7 = Charge low temp |
| 2 | bit 0 = Discharge low temp · bit 1 = Charge MOS bad · bit 2 = Discharge MOS bad · bit 3 = Internal comm error |
| 3–7 | Unread by the app; all `0x00` in both sessions |

Fault names come from the `z90` enum (`jadx-out/sources/defpackage/z90.java`), with Chinese descriptions: 充电过流 (charge over-current), 放电过流, 短路保护 (short circuit), 充电高温, 放电高温, 充电低温, 放电低温, 充电MOS损坏, 放电MOS损坏, 内部通讯异常.

**8906 layout:**

| Offset | Meaning |
|---|---|
| 0 | Unknown, never read. `0x06` in both sessions (see 8905 note). |
| 1–4 | Unread by the app; all `0x00` in both sessions |
| 5 | bit 0 = Cell diff large · bit 1 = Total over-voltage · bit 2 = Total under-voltage · bit 3 = Ultra high temp · bit 4 = MOS high temp · bit 5 = Env low temp · bit 6 = Env high temp · bit 7 = Cell fail |
| 6 | bit 3 = Battery lost (other bits of byte 6 unused by the app) |

Full fault list (19 codes, `z90.java`): CHARGE_OVER_CURRENT, DISCHARGE_OVER_CURRENT, SHORT_CIRCUIT, CHARGE_HIGH_TEMP, DISCHARGE_HIGH_TEMP, CHARGE_LOW_TEMP, DISCHARGE_LOW_TEMP, CHARGE_MOS_BAD, DISCHARGE_MOS_BAD, INTERNAL_COMM_ERROR, CELL_DIFF_LARGE, TOTAL_OVER_VOLTAGE, TOTAL_UNDER_VOLTAGE, ULTRA_HIGH_TEMP, MOS_HIGH_TEMP, ENV_LOW_TEMP, ENV_HIGH_TEMP, CELL_FAIL, BATTERY_LOST.

Observed values (**confirmed**, no faults in either session) — full values and
timestamps in `LOG-SNIFFING-RECORDS.md` §4.5: 8905 =
`07-00-00-00-00-00-00-00`, 8906 = `06-00-00-00-00-00-00` in both sessions.
The app subscribes to notifications on both, but no notification was ever observed in any log, and the bit meanings above are **decompile-derived, never exercised by a live fault** — a capture with a real fault (e.g. over-current) would confirm them.

### 3.7 8908 — unknown (5 bytes, read)

**Never read by the app** — no reference to it in the parser (`qf3` reads 8902/8903/8904/8907/8905/8906 only; `of3` defines the UUID but nothing consumes it).

| Session A | Session B |
|---|---|
| `38-00-00-00-00` | `00-00-00-00-00` |

(Timestamps and raw log lines in `LOG-SNIFFING-RECORDS.md` §4.7.)

Byte 0 varies (0x38 = 56 vs 0x00), so it is live data, not a constant. **Guess** (weak): cycle count (56 vs 0 would fit two different batteries) — but there is no supporting evidence at all. Bytes 1–4 are zero in both sessions. Needs a targeted capture: read 8908 on batteries with known cycle counts / known states and correlate.

### 3.8 8901 — auth / notification channel (notify + write)

Not a telemetry characteristic. Handshake, from `jadx2/cg3.java` (class `cg3`, "Handshake" log strings are in the code):

1. Enable notifications on 8901 (`gf0.d(service 8900, char 8901)`).
2. Wait 500 ms.
3. Write the **auth payload: 17 bytes, all `0xFF`** (`of3.j`, built in `of3.java` static init: `byte[17]`, every byte `-1`).
4. Wait up to **5 s** for an 8901 notification (`bg3` awaits a deferred filled by the 8901-filtered notification flow, `ag3` + `xf3`).
5. Success = response non-empty **and byte[0] == `0x00`**; anything else throws `Auth failed: invalid response <bytes>` (`cg3.java`).

So the "authentication" is: write seventeen `0xFF` bytes, check the BMS answers with a leading `0x00`. There is no per-device secret, no challenge, no crypto. Anyone who can connect can authenticate (**confirmed** — see also §9 item 1).

**No 8901 traffic exists in any supplied log** — nRF Connect never wrote to it, and no notification was ever received. The expected response bytes (beyond "first byte `0x00`") are therefore unknown.

### 3.9 8910 — command channel (notify + write)

All battery commands are 3-byte writes **with response (write-type 2, `ff0.java` bytecode)** to 8910, service 0x8900. **Deep-pass correction:** earlier versions of this report said write-without-response — wrong. `ff0` calls `setWriteType(2)` on the pre-33 path and `writeCharacteristic(char, bytes, 2)` on API 33+. The same applies to the 8901 auth write. The 3 command bytes are unchanged. Commands are only accepted after a successful handshake, otherwise `IllegalStateException("Device not ready")` (`fg3.c`, `jadx2/fg3.java`). First bytes **[bytecode]**-verified from `Lfg3;->c` (const 16/17/18/19 + `fill-array-data` payload `10 01 0a` for Sleep):

| Command (app name, `ny5` type) | Bytes (on = `0x0B`, off = `0x0A`) | UI entry |
|---|---|---|
| **Sleep** (`my5`, "Sleep") | `10 01 0A` (fixed, no on/off) | No caller found in the decompile — defined but apparently untriggered (see note) |
| **Charge MOS** (`jy5`, "ChargeMos") | `11 01 0B` / `11 01 0A` | `m80.java` toggle → `bb0.a` → `fg3.c` |
| **Discharge MOS / Power switch** (`ky5` "DischargeMos" **and** `ly5` "SetPowerSwitch") | `12 01 0B` / `12 01 0A` | `n80.java` / `o80.java` toggles |
| **Buzzer** (`iy5`, "Buzzer") | `13 01 0B` / `13 01 0A` | `l80.java` toggle |

**This is the battery switch.** There is no separate "swap" or "relay" command over BLE — switching the battery output on/off is the discharge-MOS command `12 01 0B` (on) / `12 01 0A` (off) on 8910. The same bytes are sent by both the "Discharge MOS" toggle and the "Power Switch" toggle.

**Quirk (confirmed, [bytecode]): SetPowerSwitch and DischargeMos produce byte-identical commands.** Both branches load const `18` (`0x12`) as the first byte. Either the BMS treats "power switch" as the discharge MOS (so the two UI toggles are aliases for one function), or the app has a copy-paste bug and one of them should send a different command byte. There is no way to tell from these files — a live test (toggle each in the app while logging 8910 writes) would show whether the firmware distinguishes them. Note the pattern too: command IDs `0x10`–`0x13` with second byte always `0x01` and third byte `0x0A`/`0x0B` (off/on). `0x0A`/`0x0B` as off/on is unusual — it looks like an enum (10=off, 11=on) rather than a boolean.

**No switch traffic was captured in the supplied logs.** The nRF logs contain no writes at all. To observe a real switch command, capture while tapping the power/MOS toggle in Swap Assistant (see §8).

---

## 4. Nordic UART service (6e400001-…) on this device

**Present on the device, never used by the app (confirmed).**

- The strings `6e40` / `nordic` / `UART` do not appear anywhere in either DEX file (`strings` on `classes.dex` + `classes2.dex`).
- The app's BLE layer (`gf0`, `of3`) references only the 0x8900 service. There is no UART UUID constant, no UART read/write, no Fardriver-style frame (`AA …`, `0xE2`/`0xE8`/`0xEE`/`0xF4`) anywhere in the decompiled code.
- The nRF logs show zero UART traffic: no writes to 6e400002, no notifications from 6e400003, despite nRF subscribing to TX notifications at connect.

Conclusion: this is a **battery BMS module that happens to expose the Nordic UART service** — almost certainly the same BLE module/firmware family as the Fardriver controller modules (which use the identical UART UUIDs), with the UART left unconnected. Swap Assistant reads the battery **exclusively** via the 0x8900 service. The UART is vestigial here; do not expect Fardriver frames from it unless the firmware is proven otherwise by a live capture.

---

## 5. How the app reads the battery (standalone sequence)

From `fg3` (BLE manager), `uf3` (connect), `cg3` (handshake), `qf3` (poll loop), `bb0` (command entry). All **[jadx]** except where noted.

1. **Scan** — unfiltered scan, `SCAN_MODE_LOW_LATENCY`. The connect path matches by **exact advertised-name equality** (`ve0.java`: `jp3.r(name, expectedName)`); a second scan path (`ye0.java`) collects name/RSSI/address into a map filtered by a name predicate (predicate not traced).
2. **Connect by MAC** — `fg3.f(macAddress)` → `gf0.b(address)` → `connectGatt(TRANSPORT_LE)`, then `discoverServices()`.
3. **Handshake** (`cg3`): enable notifications on **8901** → wait 500 ms → write **17 × `0xFF`** to 8901 → wait up to 5 s for an 8901 notification whose first byte is `0x00`. Failure = `Auth failed: invalid response …`.
4. **Poll loop** (`qf3`, repeats roughly every 1 s — `ec2.F(1)` duration, inferred to be 1 second): read **8902** → read **8903** → read **8904** → read **8907** → build the state (cells, min, max, `min − max` diff — see §3.2 bug note) → **if fault flag set, also read 8905 → 8906** and decode the fault bits → emit the state object (`aa0`). The loop runs until disconnect.
5. **Commands** — only after handshake: write 3 bytes to **8910**, write-type 2 with response (see §3.9 table).
6. **Notifications** — the app subscribes only to 8901 (handshake response). It does **not** subscribe to 8905/8906/8910 notifications; it polls by reads. It does not read 8908 at all.

State object fields (`aa0.java`, labels from the app's own debug screen, `p70.java`): total voltage (V), total current (A), SOC %, SOH %, MOS temp °C, fault flag (yes/no), fault list, cell-voltage list (mV), state enum, speed km/h, temp extremes (°C pair), cell count, BMS status code, cell min/max (mV), voltage diff (mV, sign-bugged).

---

## 6. Battery fields — summary table

| Field | Source | Bytes / decode | Confidence |
|---|---|---|---|
| Pack voltage | 8902 [1:3] | u16 BE /100 → V | confirmed |
| Pack current | 8902 [3:5] | i16 BE /100 → A (sign convention unresolved) | confirmed (sign: guess) |
| SOC | 8902 [5] | u8 → % | confirmed |
| SOH | 8902 [6] | u8 → % (reads 0 in both logs) | confirmed (meaning of 0: likely) |
| Speed | 8902 [7] | u8 → km/h | confirmed |
| MOS temperature | 8902 [9] | °C | confirmed |
| Temp extremes | 8902 [10], [11] | °C pair (min/max order unresolved) | confirmed |
| Cell count | 8902 [13] | u8 (20) | confirmed |
| BMS status | 8902 [14] | code 0–10 (0=Normal … 10=Balancing) | confirmed |
| Fault flag | 8902 [15] | ==1 → fault present | confirmed [bytecode] |
| State (Moving/Static/Storage/Sleep…) | 8902 [0] | enum 0–4 | confirmed |
| Cell voltages 1–10 | 8903 | 10× u16 BE mV, skip 0xFFFF | confirmed |
| Cell voltages 11–20 | 8904 | 10× u16 BE mV, skip 0xFFFF | confirmed |
| Cell voltages 21–30 | 8907 | 10× u16 BE mV (all 0xFFFF here) | confirmed |
| Cell min / max / spread | derived from 8903+8904+8907 | min, max; stored diff = min−max (bug) | confirmed [bytecode] |
| Faults (19 codes) | 8905 [1][2], 8906 [5][6] | bitfields, read only when fault flag set | likely (never exercised live) |
| Unknown byte | 8902 [8], [12] | always 0x00 in logs | confirmed (unknown) |
| Unknown tail | 8902 [16:19] | `56 05 58 05` vs `00 00 00 00` | confirmed (unknown) |
| Unknown register | 8908 (5 B) | byte 0 varies (0x38 vs 0x00); never read by app | confirmed (unknown; cycle-count guess) |
| Unknown counters | 8905 [0]=0x07, 8906 [0]=0x06 | never read by app | confirmed (unknown) |
| Model / firmware | 0x2A24 / 0x2A28 | ASCII `BR1601A` / `Ver1.0.0_250221` | confirmed |
| Serial / name | 0x2A00 / advertisement | `BTD07304512…` (25 chars; GATT read truncates to 20) | confirmed |
| Power switch / discharge MOS | 8910 write | `12 01 0B` on / `12 01 0A` off | confirmed |
| Charge MOS | 8910 write | `11 01 0B` / `11 01 0A` | confirmed |
| Buzzer | 8910 write | `13 01 0B` / `13 01 0A` | confirmed |
| Sleep | 8910 write | `10 01 0A` (no caller found) | confirmed (existence); use: unknown |
| Auth | 8901 write + notify | write 17× `0xFF`, expect reply starting `0x00` | confirmed |

---

## 7. Other battery protocols in the APK (not BLE)

The battery is also managed through the **cloud REST API** — this is the operator-facing side of the same system. No MQTT broker, no `wss://` endpoint, and no second BLE device type were found anywhere in the APK (case-insensitive grep over all 11,494 decompiled files).

- **Base URLs** (DEX strings): `https://s-swap-manage-api.hinergi.com/` (main management API) and `https://s-ebike-manage-api.hiswapgo.com/ebmanage/`.
- **Battery service** (`defpackage/cb0.java`, Retrofit interface): `manage/battery/list`, `manage/battery/detail/{sn}`, `manage/batteryLog/list`, `manage/batteryAlarm/list`, `manage/batteryAlarm/code/list`.
- **Server-side remote battery control** (`cb0.java`) — mirrors of the BLE commands, executed by the server instead of over BLE: `manage/battery/control/restart`, `manage/battery/control/setMos`, `manage/battery/control/setBuzzer` (all POST, `Map<String, Object>` params).
- **Operator battery ops** (`com/haitai/swapop/data/source/remote/api/OpService.java`): `manage/op/battery/bind`, `manage/op/battery/unbind`, `manage/op/battery/exchange` (the swap itself, server-side), `manage/op/battery/batteryLife`, `manage/op/battery/batteryFault`, `manage/op/battery/usedSet` (set battery type).
- **Auth**: phone + SMS code login (`manage/user/loginCode/{phone}` in `AccountService`); `LoginDto` carries a `token`, `appAuth` map, city list, channel QR code, merchant code. A persistent-cookie-jar library (`com.franmontiel/persistentcookiejar`) is bundled, so sessions survive restarts.
- **Motorcycle remote control** (`defpackage/yd2.java`): `manage/control/start` and `manage/control/lock` — the operator app can remotely start and lock bikes through the server, plus `manage/motorcycle/list` / `manage/motorcycle/detail/{id}`.

---

## 8. Cabinet / swap-station protocol

**There is no cabinet BLE protocol in these files. The cabinet side is server-side only (confirmed).**

No BLE service, characteristic, scan, or frame for a cabinet exists anywhere in the APK: searches for `cabinet`, `station`, `slot`, `bay`, `locker`, `door`, `swap`, `check-in`, `check-out`, `kabinet`, `stasiun`, `tukar`, `kunci`, `pintu` find only REST DTOs and UI strings. All cabinet interaction goes through the management API at `https://s-swap-manage-api.hinergi.com/`.

**Cabinet REST API** (`com/haitai/swapop/data/source/remote/api/CabinetService.java`, Retrofit; `ic5` = POST, `l43` = GET):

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

**Cabinet model** (`CabinetDto.java`): `{id, sn, name, merchantName, status, address, lonLat, doorCount, emptyCount, failedCount, onlineStatus, threshold, voice, urls, doorList[]}`. Each cabinet has a `doorList` of `Door` objects (per-slot state). The workspace UI shows cabinet status as online / offline / fault / disabled (`ui/features/workspace/b.java:159-176`).

**Swap flow as implied by the endpoints (inferred, not a live trace):** create a cabinet flow order (`cabinetFlowOrder/create`) → submit outbound/inbound scans (`cabinetFlowOrder/outbound` / `inbound`, with a scanned battery/code) → sign the order (`cabinetSignOrder/sign`) → the server drives the cabinet hardware (door open, slot assignment) — the phone never talks to the cabinet directly. Note that **open-all-doors sends the operator's GPS coordinates** (`longitude`, `latitude` in the request) — presumably a proximity check.

**Related operator endpoints:** `manage/station/list`, `manage/station/save`, `manage/station/batteryList/{id}`, `manage/station/swapAgent/list`; cabinet on/off-shelf via `manage/op/cabinet/onshelf` / `offshelf` (`OpService.java`).

**What would reveal the actual cabinet-side protocol:** it is not in this APK. It would need a capture of the cabinet's own network traffic (cabinet ↔ server channel — likely MQTT/HTTPS from the cabinet, but that is a guess), or the server-side code. The APK only shows the operator → server API.

---

## 9. Interesting code found while reversing

Curated items only. Each: what, where, why. Confirmed vs inferred is stated per item.

1. **The BLE "auth" is seventeen `0xFF` bytes (confirmed).** `of3.j` (`jadx-out/sources/defpackage/of3.java:17-24`) is a 17-byte array filled with `-1`, written to 8901; success is any reply starting with `0x00` (`cg3.java`). No secret, no challenge, no crypto. Anyone who can open a BLE connection can authenticate. This is the weakest link in the battery protocol.
2. **Power Switch and Discharge MOS send identical bytes (confirmed, [bytecode]).** `Lfg3;->c` loads const `18` (`0x12`) for both `ly5` (SetPowerSwitch) and `ky5` (DischargeMos). Either the firmware aliases them, or the app has a copy-paste bug and one toggle is dead. A live capture toggling each would settle it.
3. **Cell-spread sign bug (confirmed, [bytecode]).** The stored "voltage diff" is `min − max` (≤ 0), so the debug screen's "> 100 mV" warning can never fire (§3.2).
4. **jadx inverts two conditions in the battery parser (confirmed, [bytecode]).** The decompile shows the fault flag as `byte[15] != 1` and the 8905/8906 reads as gated on `!fault`; the bytecode shows the opposite in both cases: fault = (`byte[15] == 1`), and the fault registers are read only when fault is set. Lesson: do not trust the `qf3` decompile without checking the Dalvik.
5. **A full hidden debug battery screen ships in the release build (confirmed).** `p70.java` + `qn6.c` render total voltage/current, SOC, SOH, MOS temp, state, speed, BMS status code, cell count, temp/voltage extremes, voltage diff, fault flag, and every cell voltage (formatted `%02d:%d`, grouped in 4s) — reachable through a navigation destination (`zw.java:487`, case 19). The exact user-facing entry point (tap sequence / debug menu) was not traced.
6. **A 0x8909 UUID is defined and thrown away (confirmed).** `of3.java` static init calls `a("8909")` and discards the result; no 0x8909 characteristic exists on the device. Dead code from a removed characteristic.
7. **0x8908 exists on the device but the app never reads it (confirmed).** A live characteristic with varying data (§3.7) is completely ignored by the app — the most likely place new information is hiding.
8. **Two Google API keys are embedded in the DEX strings (confirmed, values withheld).** `strings` on `classes.dex`/`classes2.dex` finds two `AIza…` keys; one is used as `X-Goog-Api-Key` by the Maps stack (`pc2.java:551-556`). They are not reproduced here. Rotating/least-privilege-restricting them is worth doing.
9. **No anti-tamper / root detection in app code (likely).** Greps for RootBeer/SafetyNet/Frida/Xposed/Magisk/`/system/bin/su` hit only Material/HMS library false positives. No emulator or debugger checks were found in the app's own classes.
10. **Huawei's network stack is bundled alongside Google Maps (confirmed presence, role inferred).** `com.huawei.hms.network.embedded` (Huawei Network Kit) and HMS Scan Kit ship in the APK; the Retrofit services use it as the HTTP layer. Unusual for an app that also uses Google Maps — likely a build-flavour leftover (the metadata string `app_prodHinergiRelease` appears in every service).
11. **Fault strings are Chinese in an Indonesian/English app (confirmed).** The `z90` fault enum descriptions are Chinese (充电过流, 短路保护, …) — the BMS fault vocabulary comes straight from the Chinese vendor SDK, untranslated.
12. **Motorcycle remote start/lock via server (confirmed).** `manage/control/start` and `manage/control/lock` (`yd2.java`) — the operator app can start and lock bikes remotely. Worth knowing for the threat model: a compromised operator token can move bikes, not just read batteries.
13. **BLE logging goes through a tree array that starts empty (likely a no-op in release).** All BLE log calls (`"BLE Notification: <uuid> -> <bytes>"`, `"Handshake: …"`) funnel through `g47.a(...)` iterating `as7.b`, which is initialised as an empty array (`as7.java`). Whether anything ever plants a tree was not traced — in the default state these logs go nowhere.
14. **Scan matches by exact name equality (confirmed).** `ve0.java`: the connect path only fires when the advertised name equals the expected name exactly — no prefix matching, no service-UUID filter. The app must already know the battery's full name to connect.
15. **The `Sleep` BLE command exists but has no caller (confirmed).** `my5` ("Sleep", `10 01 0A`) is defined in `fg3.c` but no UI or service code was found constructing it. Possibly dead code, possibly triggered from a path jadx failed to decompile.

---

## 10. Open questions / what to capture next

Exact nRF Connect steps for each. In every case: connect to the battery, keep the log running, do the action, note the wall-clock time of the action, and save the log.

1. **Observe a real switch command.** Connect, subscribe to 8901/8910 notifications, then in Swap Assistant tap the Power Switch / Discharge MOS toggle (note the time). Expected: a write to 8910 of `12 01 0B` (on) or `12 01 0A` (off). This also settles whether the two toggles differ. *Status: not in any supplied log — no writes exist in them at all.*
2. **Observe the auth handshake.** Same setup, but capture the moment Swap Assistant connects: the 17×`0xFF` write to 8901 and the notification reply (first byte should be `0x00` — record the full reply bytes).
3. **Decode 8908.** Read 8908 on several batteries with known cycle counts / known states and correlate byte 0 (0x38 vs 0x00 so far). Also re-read it after a charge cycle.
4. **Confirm the fault-bit meanings.** Trigger a real fault if safe (e.g. a controlled over-current / over-temp condition) with fault flag set, and record 8905/8906. Also record 8902 byte 15 and byte 14 (BMS status) during the fault.
5. **Settle the current sign.** Record 8902 during known charging and known discharging; check whether negative means charging.
6. **Identify bytes 16–19 of 8902 and byte 0 of 8905/8906.** Log 8902/8905/8906 across batteries of different age, capacity, and state; look for correlation with cycle count, capacity, or firmware.
7. **Confirm SOH.** Find a battery whose SOH is not 0 (both logs show 0) — if none exists, SOH may be unimplemented in this firmware.
8. **Probe the UART.** Write a Fardriver-style frame (or any bytes) to 6e400002 and watch 6e400003 for a response; also watch TX during normal operation. This tests whether the UART is truly dead or just unused by the app.
9. **Cabinet-side protocol.** Not obtainable from this APK — needs a capture of cabinet ↔ server traffic, or the cabinet firmware/server code.
10. **The dated log's reliable write.** The dated sniffing log shows
`gatt.beginReliableWrite()` with no following writes and no abort/commit, and
a disconnect with Error 8 (GATT CONN TIMEOUT). Full timeline in
`LOG-SNIFFING-RECORDS.md` §6. No payload was ever sent — most likely an
accidental nRF UI tap, not app behaviour. No follow-up needed unless it recurs.

---

## Appendix — evidence index

- APK: `~/workspace/user/files/Swap_Assistant_P_com.hinergi.swap.op_V_v1.33.0_20_ehua.apk`; extracted to `~/workspace/swap-assistant-inspect/apk/`; jadx output `~/workspace/swap-assistant-inspect/jadx-out/` (11,494 files) and `~/workspace/swap-assistant-inspect/jadx2/` (bad-code re-decompile of `qf3`, `fg3`, `cg3`, `rf3`, `tf3`).
- Key files: `jadx-out/sources/defpackage/of3.java` (UUIDs + 17×FF auth payload), `gf0.java` + `xe0.java` (BLE client/callback), `fg3.java` (manager, cell parser, command sender), `qf3.java` (poll loop + fault bits), `cg3.java` (handshake), `aa0.java` (state object), `nb0.java` (state enum), `z90.java` (fault enum), `p70.java` (debug battery screen), `ly5/jy5/ky5/iy5/my5.java` (commands), `l80/m80/n80/o80.java` (UI toggles), `bb0.java` (command entry), `ve0.java`/`ye0.java` (scan callbacks), `com/haitai/swapop/data/source/remote/api/CabinetService.java`, `OpService.java`, `defpackage/cb0.java` (battery REST), `defpackage/yd2.java` (motorcycle control).
- Logs: analysed separately in [`LOG-SNIFFING-RECORDS.md`](LOG-SNIFFING-RECORDS.md) — per-log timelines, raw hex, decoded sessions, duplicates (only 2 distinct sessions in 8 files), and what the logs do not contain. Source files stay in `~/workspace/user/files/` and are **not** copied into this tree (see repo notes in `README.md`).
- Clone: `btdump/btd07304512szht250825373/ble.json`, `peripheral/adv.json`, `manifest.json`.

---

## 11. Deep pass (2026-12-05) — what changed vs. the first version

Three targeted passes (BLE unknowns, native/UART, full server API), all bytecode-verified where it matters. Corrections first, then new findings.

### 11.1 Corrections to the first version

1. **Writes are WITH response, not write-without-response (confirmed [bytecode]).** `ff0` uses write-type 2 on both API paths — `setWriteType(2)` pre-33, `writeCharacteristic(char, bytes, 2)` on API 33+. This applies to the 8901 auth write AND the 8910 commands. The 3 command bytes are unchanged. `SwapBatteryBleClient.kt` now uses `WRITE_TYPE_DEFAULT` for 8910 commands.
2. **Voltage extremes are swapped on the debug screen (confirmed [bytecode]) — new bug.** `qf3` builds cell stats with `aa0.a(..., min, max, diff, 16255)`; resolving the `aa0.a` copy-mask (bit set = keep old, clear = take passed value) shows `aa0.o` ← min and `aa0.p` ← max, but `aa0.toString()` labels them `maxCellVoltage` / `minCellVoltage`, and `p70.java:283` feeds `(aa0.o, aa0.p)` into `"最高:%1$dmV / 最低:%2$dmV"` (Max/Min). The screen shows the minimum under the "max" label and vice versa. Independent of, and in addition to, the known `min − max` diff bug. The parser does NOT reproduce this bug.
3. **Temp-extreme order resolved as app behaviour (confirmed [bytecode + p70 + strings]).** `aa0.k` = 8902 byte 11, `aa0.l` = byte 10; `aa0.toString()` names them `maxCellTemp` / `minCellTemp`; `p70.java:282` formats `(aa0.k, aa0.l)` as `"最高:%1$d°C / 最低:%2$d°C"`. So the app displays byte 11 as max and byte 10 as min. Whether the *firmware* actually puts max in byte 11 is still unconfirmed (in both sessions byte 11 = byte 10 + 1, consistent with max/min but also with two sensors 1 °C apart). The parser now exposes `tempExtremeMaxC()`/`tempExtremeMinC()` following the app's convention.

### 11.2 BLE unknowns — deeper verdicts

- **8908: still unknown; cycle-count hypothesis now WEAKER.** Exhaustive search: `"8908"` occurs once in DEX strings and only in `of3` static init, where `a("8908")` and `a("8909")` are called and their return values discarded (no `sput-object` — bytecode). No parser touches a 5-byte value (`qf3` reads only 8902/8903/8904/8907/8905/8906; `fg3.j` requires length ≥ 20; 8905 ≥ 8, 8906 ≥ 7, 8902 ≥ 16). No UI displays it (`aa0` has 17 fields, all accounted for). Cloud DTOs checked field-by-field (`BatteryDetailDto`, `BatteryListDto`, `BatteryLifeDto`, `BatteryAlertsDto`, `BatteryWarnDto`, `BatteryAssetDto`) — **no cycle-count, capacity, odometer, or SOH field exists for batteries anywhere, BLE or cloud**. Against cycle count: one battery reads byte 0 = 0 while at 77% SOC — a used swap battery with zero cycles is implausible unless that unit is brand-new (unevidenced). Other hypotheses (bitfield 0x38, remaining capacity, temperature, odometer fragment) all fail on the evidence — see §10. Exact capture needed: read 8908 on batteries with known cycle counts from the operator system, same battery before/after N full cycles, and after a charge session.
- **8902 bytes 16–19: still unknown.** Never read — `qf3.v` reads offsets 0, 1, 3, 5, 6, 7, 9, 10, 11, 13, 14, 15 only; offsets 8, 12, 16–19 never accessed, and the length guard is `>= 16`. No matching constant/field anywhere (1366/1368/22021/22533, 0x0558, 0x5605, 0x05580556 all absent except unrelated Huawei table hits). Interpretations: LE u16 pair 1366/1368 (differ by exactly 2 — slightly more natural), BE u16 22021/22533, LE u32 89,411,414, BE u32 1,443,936,261. The all-zero second session is the strongest constraint: whatever it is can legitimately be zero on a working battery — arguing against a lifetime cumulative counter and towards something session/state-dependent or only populated in some mode. Exact capture needed: repeated 8902 reads on one battery across idle / charging / discharging / post-charge, plus cross-battery comparison against operator cycle/total-Ah figures for the same serials.
- **Current sign: still not settled by code, but negative = charging is now LIKELY (circumstantial).** The app never interprets current: debug screen shows it raw (`p70.java:184`, `"%.2f A"`, sign preserved), log line raw (`k80.java`), and there is no comparison against 0, no charge/discharge derivation, no alarm threshold, no cloud upload of BLE current (no BLE→cloud telemetry upload exists at all). The only charge/discharge vocabulary is server-side (`BatteryDetailDto.chargeStatus` → 充电/放电/充电在位/负载在位/空载). Physics narrows it: the −8.45 A session shows a Static battery at 0 km/h — no load to discharge 8.45 A into — so negative = charging (on a charger/in a cabinet while static) is the only sensible reading. Exact capture needed: 8902 during known charging (SOC rising) and known discharging (SOC falling).
- **SOH: displayed raw, never used; 0 most likely means "not reported" (likely).** Shown only as `"SOH", aa0.d + "%"` (`p70.java:187`) and in the `k80` log line. Never uploaded, never thresholded, never used in any derivation. A true 0% health on two working batteries is implausible. Exact capture needed: any battery whose 8902 byte 6 is non-zero; if none exists across several batteries, treat SOH as unimplemented in FW `Ver1.0.0_250221`.
- **Fault registers: all 19 bit meanings CONFIRMED as the app's decoding** (jadx2 + bytecode spot-check of `qf3` case 6, `fg3.i(value, bit)`). They remain **unexercised by live data** — no fault was ever observed. **BLE faults are never sent to the server and never translated into server alarm codes** — the two vocabularies are unrelated: server alarms come from `GET manage/batteryAlarm/code/list` (`BatteryAlarmCodeDto{alarmCode, name}` → `d60.java` filter list) and `POST manage/batteryAlarm/list` (`BatteryAlertsDto` → `a60.java` → `v20.java` list). `OpService manage/op/battery/batteryFault` → `BatteryWarnDto{alarmDesc, solution, time}` has **no UI consumer** in the decompile. 8905 bytes 0, 3–7 and 8906 bytes 0–4 are never read (byte 0 = 0x07/0x06 still unexplained). Only bit 3 of 8906 byte 6 is used.
- **8901 auth reply: exact shape pinned (confirmed [bytecode]).** `cg3.v` insns 108–122: any non-empty response whose first byte is `0x00` passes; nothing else is checked (a 1-byte `[0x00]` passes; a 100-byte reply starting `0x00` passes; bytes `[1..]` never inspected). Full sequence: (1) collector `ag3` starts BEFORE notifications are enabled (a stale 8901 notification arriving between enable and the auth write would be accepted — race, untestable statically); (2) enable notifications on 8901 — `ENABLE_NOTIFICATION_VALUE` (notifications, not indications), wrapped in its **own 5 s timeout**; failures throw `hf0("CCC descriptor not found" / "setCharacteristicNotification failed" / "GATT write descriptor failed")`; (3) delay **500 ms**; (4) write 17 × `0xFF` (write-type 2, no timeout on the write itself); (5) wait up to **5 s** for the first 8901 notification. Failure: timeout → `TimeoutCancellationException`; empty reply → `Auth failed: invalid response []`; first byte ≠ 0 → `Auth failed: invalid response [..full bytes..]`. All caught, logged via `fg3.g`, deferred cancelled, **rethrown** — `uf3` sets connection state to `qy5(Error)`. **No retry and no automatic disconnect** — the GATT connection stays up until the user disconnects, the ViewModel is cleared, or the link drops. No user-facing toast/dialog for auth failure in the decompile. Exact capture needed: live capture of Swap Assistant connecting — the full notification reply bytes (length + all bytes).

### 11.3 UART + native — deeper verdicts

- **UART is truly dead *in this app* (confirmed).** `strings` on both DEX files for `6e40|nordic|uart` returns nothing; word-boundary `fardriver|yuanqu` returns nothing (earlier "Fardriver" hits were false positives on `foc` in `focus`/`autoFocus`). Only one UUID factory exists (`of3.a(str)`), called only with `"8900"`–`"8910"`; every BLE call site passes only `of3` constants. No `DexClassLoader` instantiation in app code; `Class.forName` hits are all standard-library/framework probing (SystemProperties, BouncyCastle/Conscrypt, protobuf, media3). **No `System.load` / `loadLibrary` call in `com/haitai` or `defpackage` app code at all.** No classic-Bluetooth back door (`BluetoothSocket`/`createRfcommSocket`: zero hits in app code). **Still unknown:** whether the *battery firmware's* UART does anything — only a live probe settles that.
- **Native libraries: NONE in this APK file — but it is a Play split base APK (confirmed).** 796 zip entries, zero `lib/` entries, zero `.so` files. Manifest declares `requiredSplitTypes="base__abi,base__density"`, `com.android.vending.splits.required=true`, `derived.apk.id=4`, stamp `STAMP_TYPE_DISTRIBUTION_APK` from Play Store; `META-INF/` has no `.RSA`/`.SF`/`.MF` (Play App Signing). The two `loadLibrary` calls in the DEX prove native libs exist in the installed app: `androidx.graphics.path` (Compose graphics, pre-API-34) and `scannative` (HMS ScanKit OpenCV — QR/barcode image processing only: `QRCornerDetect`, `QuadFitting`, `adaptiveBinary`, `multiBarcodeDetect`, etc.). Both are library code, loaded lazily/guarded. So no native-lib strings could be run for UART/Fardriver/BMS terms — and a hidden native UART path is not plausible. Remaining check if the ABI split is ever obtained: `strings` on `libscannative.so` / `libandroidx.graphics.path.so`.
- **Company ID 0x1DA0 = 7584: NOT a SIG-assigned ID (confirmed — stronger than "unverified").** Fetched the Nordic mirror of the official SIG list (4,076 entries): code 7584 is absent; highest assigned below reserved 65535 is 4428. It is vendor-private / self-allocated. The manufacturer payload (`02 0E 34 34`) is Haitai-private format, undocumented.
- **BR1601A: no public trace found.** Web search finds no direct hit; closest is LiBat's BMS1601 (different product, 6–16-cell BMS board with CAN/RS485/Modbus) — no evidence of any relation, likely a coincidental name collision. `BR1601A` / `BTD07304512` appear nowhere in either DEX — the model/firmware strings exist only on the device (GATT reads), never in the app. **BLE chip identity (Nordic vs Telink vs Realtek vs other) is unknown and not determinable from this APK** — the Nordic UART UUID is not evidence of a Nordic chip (any vendor can implement it). What could identify it: physical module label / FCC ID, teardown photo, or chip-specific GATT behaviour.
- **Anti-tamper / root detection: CONFIRMED absent — stronger than before.** `RootBeer`, `SafetyNet`, `PlayIntegrity`, `Magisk`, `Superuser`, `droidguard`, `TracerPid`, `ptrace`, `isDebuggerConnected`, `/system/bin/su`, `test-keys`, `ro.debuggable`: 0 hits each. `frida` = 1 hit (`FRIDAY` day-of-week); `xposed` = 3 hits (Material "Exposed Dropdown Menu", ScanKit over/under-exposed) — all false positives. The only emulator check is Huawei network-library code (`i58.java:350-351`, `Build.DEVICE` contains `emulator|…`) used only for timeout tweaks. No SafetyNet/Integrity API, no `android:debuggable`. **The app runs unmodified on rooted devices, under Frida, on emulators, and under a debugger, with no detection and no response.** Combined with the 17×`0xFF` BLE auth and token-only server auth, there is no client-side integrity layer anywhere in this build. Still unknown: whether the *server* checks device integrity at login — no client-side evidence either way.
- **Manifest facts (decoded with androguard):** package `com.hinergi.swap.op`, v1.33.0 / code 58, `minSdk 32`, `targetSdk 36`, `compileSdk 36`, no `android:debuggable` attribute (→ not debuggable), `allowBackup="false"`, `extractNativeLibs="false"`, `enableOnBackInvokedCallback="true"`, app class `com.haitai.swapop.SwapOpApp`. **Only one exported activity** (`MainActivity`, MAIN/LAUNCHER — the only intent filter in the app); **zero deep links** (no `VIEW`/`BROWSABLE` filter, no custom scheme/host). 9 activities, 4 services (AMap APSService, Firebase datatransport ×2, Huawei ServiceDiscovery), 2 receivers, 4 providers. Permissions are minimal and BLE-appropriate (12: INTERNET, CAMERA, network/wifi state, coarse+fine location, VIBRATE, legacy BLUETOOTH/BLUETOOTH_ADMIN, BLUETOOTH_SCAN with `neverForLocation`, BLUETOOTH_CONNECT, plus one signature-level permission). No `BLUETOOTH_ADVERTISE`, no background location, no `REQUEST_INSTALL_PACKAGES`, no SMS/call-log permissions.
- **No app `BuildConfig` class at all (confirmed).** Only 8 library `BuildConfig`s survive. Debug/feature gating cannot be read off a BuildConfig; it must be inferred from behaviour. Build flavour `app_prodHinergiRelease` survives only inside Kotlin `@Metadata`.
- **Network security config is debug-overrides only — inert in this release (confirmed).** Only `<debug-overrides><trust-anchors><certificates src="user"/></trust-anchors></debug-overrides>`; no `<base-config>`, no pinning, no cleartext rule. A *debuggable* build of the same app would trust user-installed MITM certificates.
- **No Firebase / Crashlytics / Sentry / Bugly / Umeng analytics SDK (confirmed).** `firebase` hits are encoder plumbing only. Present instead: Huawei HiAnalytics inside HMS libraries, Google datatransport plumbing — telemetry plumbing with no evidence the app itself logs analytics events.
- **AMap (AutoNavi) location stack alongside Google Maps (confirmed).** Manifest service `com.amap.api.location.APSService`, `<queries>` lists 12 map packages. AMap API key is empty in the manifest — runtime keying unknown. Three vendors' stacks in one app (AMap + Google Maps + Huawei Network Kit).
- **Assets:** `assets/angle.ms`, `corner.ms`, `detect.ms` are HMS ScanKit ML models (magic `MSL2`), not firmware. `assets/surveyForOp.json` (13,839 B) is the "FORM SURVEY - SEWA MILIK HINERGI E-MOTOR" rental-onboarding survey — the operator workflow extends beyond batteries/cabinets into rental onboarding. Also `assets/dexopt/baseline.prof`, `assets/PublicSuffixDatabase.list`, `assets/grs_sdk_*_config.json`.
- **No feature flags / remote config / A-B testing in app code (confirmed).** Behaviour is compiled in, not server-gated.
- **Crypto in the DEX is TLS-library furniture only (confirmed).** Only `qj9.java` (TLS cipher-suite name table, including legacy RC4/DES/3DES/EXPORT suite *names*) and `b85.java` (a `MessageDigest` interface param) in app code; no app-level encryption/hashing/signing of stored data; no `EncryptedSharedPreferences`/MMKV.
- **HMS dynamic-feature loading is present but scoped to Huawei modules (confirmed).** `DexClassLoader`/`PathClassLoader` subclasses in HMS code load HMS dynamic modules (ScanKit, Network Kit) from HMS Core at runtime. No app code path feeds them an arbitrary dex.
- **WebView/H5 surface is small and known (confirmed).** Only hosts: the two management APIs, `s-native-h5-web.hinergi.com` (privacy + reward-rules H5 pages), `maps.googleapis.com`, plus Google support/privacy/issue-tracker URLs and `beian.miit.gov.cn` (Chinese ICP filing).
- **Debug battery screens are real Compose navigation destinations with typed routes (confirmed, entry point still untraced).** `BatteryBleInfoRoute(sn=…)` (required serial), `BatteryBleListRoute`; `zw.java:485-487` case 19 renders via `qn6.c`. The only referencing app file (`ui/features/workspace/b.java:449`) is a jadx dump-skipped method; no "debug" menu string exists. Likely reachable from a workspace/settings long-press or hidden menu — unknown exactly how.

### 11.4 Server-side — full surface (deep pass)

Full tables are in `BATTERY-FINDINGS-REPORT.md` §4 (deep pass). Headlines, all confirmed:

- **20 Retrofit service interfaces, 131 methods, 128 distinct paths.** Annotation mapping bytecode-verified (`ic5`=POST, `l43`=GET, `pf0`=`@Body`, `xi5`=`@Path`, `o06`=`@Query`; also `mo1`=DELETE, `jc5`=PUT, `hc5`=PATCH). Every method returns `Result<T>` (`be6`).
- **HTTP stack (DI graph, bytecode-verified):** two Retrofit instances — main `https://s-swap-manage-api.hinergi.com/` and ebike `https://s-ebike-manage-api.hiswapgo.com/ebmanage/` — sharing one OkHttpClient, one Moshi (with `BigDecimalAdapter`), and — quirk — **one mutable `Retrofit.Builder` singleton**. Only `jb6` (rental/shop: `shop/ops`, `op/bind`, `rental/reviewList`, `rental/review`) uses the ebike host; everything else uses the main host. OkHttpClient has **one application interceptor (`fv0(3)`)** plus `PersistentCookieJar` (SharedPrefs-backed). **No timeouts set — OkHttp defaults (10 s connect/read/write). No `CertificatePinner`, no custom `TrustManager`, no other interceptors.**
- **Auth: Sa-Token, not Bearer.** Interceptor sets `satoken: <token>` (bare, no `Bearer ` prefix), `Accept-Language` from device locale, `cityId: <id>` when set, `Content-Type: application/json` only on POST. Login: `GET manage/user/loginCode/{phone}` (SMS code) then `POST manage/account/login` with `LoginReq{areaCode, email=null, phone, pwd, merchantCode, type=4}` — **the credential is hashed client-side with plain unsalted MD5 hex** (the only `MessageDigest` use in app code). Whether `$pwd` is a password or the SMS code could not be settled (only one credential field is sent). Token stored as a plain `SharedPreferences` string (`pref_key_token`), plus `appAuth` map and `cityList` as JSON; `pref_key_city_id` = first city in `cityList`. Login states: LOGGING / VALID / INVALID / CHECKING. **No token-refresh endpoint and no refresh logic** — expiry is handled purely by error code (see below); session restore just reuses the stored token, no validate-token call exists. Logout clears token/name/phone/appAuth/city list.
- **Response envelope — wired end-to-end (confirmed).** Every endpoint returns `{code, msg, data}`; Moshi adapter `fr3` unwraps it for `Result<T>` returns: `code == 200` → data; `201/202` → throw `fu7(code, msg)` (forces logout — token cleared, state INVALID); any other code → `ek0(code, msg)`; missing `code` → error. HTTP status is never inspected by app code. No error-code catalogue exists beyond 200/201/202.
- **Retry / offline: no app-level retry, no offline queue.** Only OkHttp's built-in `RetryAndFollowUpInterceptor`. No `ConnectivityManager` guard on API calls. Pagination: `page` + `limit` in, `records` + `total` out (inconsistently — some DTOs carry `current`/`size` too); `HomeCabinetListReq` is geo-paged instead (lat/lon + `batteryVoltage` filter).
- **Transport: no websocket / MQTT / SSE / long-polling (confirmed absence).** `mqtt`, `paho`, `wss://`, `stomp`, `EventSource`, `socket.io`: 0 hits. `websocket`: 208 hits, all OkHttp/Huawei library internals; zero app classes implement `WebSocketListener` or call `newWebSocket`. Pure request/response REST over HTTPS, plus polling by re-calling list/detail endpoints. The cabinet↔server channel is not in this APK at all.
- **Signing / encryption / pinning: none.** No HMAC, signature header, timestamp/nonce, request-body encryption. The only app-code crypto is the MD5 password hash. No pinning (see §11.3 network security config).
- **Swap flow (server-driven door operation — inferred sequence, no live trace):** cabinet detail → `POST manage/cabinet/control/set/swap` (`CabinetSwapOpReq{id, doorId, plat, type, des}`) → server opens the slot → phone polls `cabinet/detail` again. **Which `type`/`plat` values the swap screen sends was not found** (the `pm0` caller is not traceable; `type` is a free `String`). The parallel generic command `POST manage/cabinet/control/set/base` (`CabinetDeviceOpReq{id, plat, type, value}`) has known codes — `xm0.java` enum: `OPEN="04"`, `DISABLE="06"`, `ENABLE="07"`, `RESTART="200"`, `SET_THRESHOLD="201"`, `SET_VOLUME="202"`; callers: restart `{id, plat=0, type="200", value=null}`, set-volume `{id, plat=0, type="202", value="<int>"}`. By analogy the swap `type` is likely another numeric code string — inferred, not confirmed. `POST manage/cabinet/control/open/all` sends the operator's GPS coordinates (proximity check, inferred).
- **Door states (confirmed from UI code, `om0.java:118–160`):** `boxStatus` 0=idle, 1=recharging, 2=recharged (chips only if `disabledStatus==1`), 5=abnormal; `doorStatus` 0=closed, **anything else including `null` = open** (null trap); `disabledStatus` 0=cabin disabled, 1=enabled; `exchangeable` >0 = exchangeable (only when `batterySn` non-empty); `batteryOnline` 1=online, 2=offline. Cabinet: `threshold` (low-battery SOC threshold, editable via `SET_THRESHOLD="201"`), `voice`, `emptyCount`/`failedCount`/`doorCount`. Kanban: `KanbanDataDto{count, onlineCount, offlineCount, faultCount, disabledCount}`.
- **Cabinet logistics — two parallel order systems, do not conflate:** (A) `CabinetFlowOrder` (cabinet transfer between holders/cities): create → outbound (scan cabinets out) → inbound (scan in, `undeliveredReason`) → detail/list → cancel; `status` is a server int with no client enum. (B) `CabinetSignOrder` (delivery sign-off): list → detail → sign (`signImages`) or `shortageSign` (`shortageReason`); **client enums confirmed:** order `PENDING=1`, `SIGNING=2`, `SIGNED=3`, `SHORTAGE=4`, `CANCELLED=5` (`isActive` = PENDING || SIGNING); per-cabinet detail `PENDING=1`, `SIGNED=2`, `SHORTAGE=3`. (C) Generic asset `FlowOrder` (warehouse movement): deploy → outBound → stockIn → sign → transfer / reportException; `FlowTicketStatus`: `PENDING=1`, `SIGNING=2`, `SIGNED=3`, `ABNORMAL=4`.
- **Battery lifecycle (server):** bind/unbind (`BindBatteryReq{sn, phone, des, type}`), **exchange** (`{sn, oldSn, newSn, phone, type}` — as-decompiled quirk, flag not certain: the Dalvik dump of `r96.n` builds `"newSn"` from the same register as `"sn"`, i.e. `newSn == sn` as decompiled; either the caller passes them intentionally equal or it is an app bug / jadx register mislabelling — do not rely on it without a live capture), remote control `restart`/`setMos`/`setBuzzer` (`{plat, sn, type}`, `plat`/`type` meanings not defined in the APK), `usedSet` (`{phone, type}`), life/faults/logs/alarms, swap history (`/manage/rentRecord/list`). Battery server states are server ints/strings with no client enum (`status`, `onlineStatus`, `activeStatus`, `chargeStatus`, `cfet`/`dfet` strings — the server mirrors BLE state as strings).
- **Cabinet lifecycle:** onshelf (`OnShelfReq{sn, name, address, lonLat, urls}`) / offshelf (`OffShelfReq{sn, des}`); camera bind/unbind/bound (`CabinetDeviceDto`); site lifecycle (`site/save` → `cabinet/add`/`remove` → `cabinet/status` → `startOperation/{siteId}` / `suspendOperation/{siteId}`). Station save encodes booleans as **1/2, not 0/1** (`status`, `businessStatus`), and joins URL lists with commas — server conventions visible only in bytecode.
- **Motorcycle control:** `manage/control/start` `{sn, start: int}` and `manage/control/lock` `{sn, lock: int}` via `ee2.b/c`; which int values the UI passes was not traced. `MotorcycleDto{sn, controlSn, lockState, runState, soc, onlineStatus, status, bindTimes, accuMileage, …}` — `lockState`/`runState` are server strings.
- **Thresholds / validation / timers:** the only numeric threshold in app code is the cabinet low-battery `threshold`. No client-side validation rules for phone/SMS/swap inputs were found. No SMS-resend countdown in the app (only the reward `withdrawCountdown` endpoint). No periodic sync timer for server data (the ~1 s loop is BLE-only). Single multipart endpoint: `/manage/files/upload/multi` → `List<UploadItemDto{name, url}>`.
- **Other services mapped (20 total):** AccountService (login/logout), CabinetService (21 methods), OpService (19), cb0 battery (8), yd2 motorcycle+control (4), m57 station (4), y01 charging pile (4), OutletService site (11), gy asset+flow orders (20), i48 user↔motorcycle (4), t48 user admin/late fee/SMS (9), rl1 coupons (4), c55 motorcycle reward withdrawal (5), g93 groups (2), k85 product order (1), OpenCityService (1), pc7 motorcycle-apply survey (4), yf7 swap/rent records (2 overloads), vq2 file upload (1), jb6 rental/shop on the ebike host (4). Full tables with DTO fields are in `BATTERY-FINDINGS-REPORT.md` §4.

### 11.5 Still unknown after the deep pass

1. 8908 byte 0; 8902 bytes 16–19 (captures specified in §10).
2. Current sign (live charge/discharge capture); SOH (any battery with byte 6 ≠ 0).
3. Fault-bit meanings as firmware truth (never live-observed); byte 11 vs 10 = max vs min as firmware truth; 8905[0]=0x07 / 8906[0]=0x06.
4. Full 8901 auth reply bytes (live connect capture).
5. UART liveness in firmware (live probe: write 6e400002, watch 6e400003).
6. ABI-split contents (`libscannative.so`, `libandroidx.graphics.path.so`).
7. BLE chip/module identity; BR1601A documentation; company ID 0x1DA0's owner.
8. `CabinetSwapOpReq.type` / `plat` values for the swap tap; `plat`/`type` ints in battery control, `BindBatteryReq.type`, `SetBatteryTypeReq.type`, `lock`/`start` ints; `LoginReq.type=4`; whether `$pwd` is a password or the SMS code.
9. Numeric meanings of server-side status ints with no client enum (battery/cabinet/flow-order/motorcycle/outlet/station/pile/rental/package/coupon/reward statuses).
10. Map-body keys for `batteryAlarm/list`, `asset/inbound|outbound|updateStatus`, `userMotorcycle/add`, reward `withdrawal/apply`, `station/list`.
11. Cookie names set by the server; whether the server checks device integrity at login; whether the release build is debuggable.
12. The cabinet↔server channel itself (cabinet firmware / server code) — not in this APK by construction.
