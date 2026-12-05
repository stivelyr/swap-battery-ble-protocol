# nRF Connect Log / Sniffing Records — Swap Assistant Battery

**Scope:** the example / sniffing records only. These are nRF Connect session logs
captured 2026-08-31 — one-off read sessions against two batteries — **not** the
reverse-engineered protocol itself. For the protocol (GATT table, byte layouts,
commands, cabinet API, interesting code) see
[`BATTERY-BLE-PROTOCOL.md`](BATTERY-BLE-PROTOCOL.md).

**Status:** example records. They show what a manual nRF Connect read session
looks like; they do **not** show the Swap Assistant app running — no app traffic
was captured in any of these logs.

**Source files** (all in `~/workspace/user/files/`):

| File | Lines | MD5 |
|---|---|---|
| `Log1_15_bobe.txt` | 43 | `32cd764da2a5008ef1609b7329f0cb22` |
| `Log2_14_hljt.txt` | 43 | `32cd764da2a5008ef1609b7329f0cb22` |
| `Log3_16_5fv1.txt` | 93 | `f3171b669b5ee145d9dc70f9f9b6074d` |
| `Log4_17_4woy.txt` | 93 | `f3171b669b5ee145d9dc70f9f9b6074d` |
| `Log5_19_w04o.txt` | 93 | `f3171b669b5ee145d9dc70f9f9b6074d` |
| `Log6_18_nb8w.txt` | 93 | `f3171b669b5ee145d9dc70f9f9b6074d` |
| `Log_2026-08-31_15_51_10_11_s29k.txt` | 102 | `57b310d853de1289bd7296aae70a2670` |
| `Log_2026-08-31_15_51_22_13_bu8b.txt` | 102 | `57b310d853de1289bd7296aae70a2670` |

## 1. Duplicates — only two distinct sessions exist

Despite 8 files, there are only **2 distinct sessions**:

- **Log1 ≡ Log2** — byte-identical (same MD5). Connect-only session, device
  `BTD07304512GDHC250706221` (`5F:E8:01:0E:34:34`), 15:51:54–15:51:57.
- **Log3 ≡ Log4 ≡ Log5 ≡ Log6** — byte-identical (same MD5). Same device as
  Log1/Log2, connect + full characteristic read, 15:51:54–15:52:57.
- **Dated pair ≡ each other** — byte-identical (same MD5). A different battery,
  `BTD07304512GDHC250706166` (`E0:FC:01:0E:34:34`), connect + full read +
  disconnect, 15:49:54–15:50:54.

So the whole set is: **Session A** (`…06221`, one connect-only copy pair +
one connect-and-read copy set) and **Session B** (`…06166`, one connect-and-read
session, duplicated). Any analysis that counts 8 logs as 8 observations is
wrong — it is 2 observations.

## 2. Session A — `BTD07304512GDHC250706221` (Log1–Log6)

Device: `BTD07304512GDHC250706221`, MAC `5F:E8:01:0E:34:34`, 2026-08-31.

### 2.1 Timeline (Log1/Log2 — connect only, 43 lines)

| Time | Event |
|---|---|
| 15:51:54.741 | Connecting to `5F:E8:01:0E:34:34`; `connectGatt(autoConnect = false, TRANSPORT_LE, preferred PHY = LE 1M)` |
| 15:51:56.290 | Connection state changed, status 0 → CONNECTED |
| 15:51:56.312 | Discovering services (`gatt.discoverServices()`); ACL_CONNECTED broadcast |
| 15:51:57.326 | Connection parameters updated (interval 7.5 ms, latency 0, timeout 5000 ms) |
| 15:51:57.635 | Services discovered, status 0 |
| 15:51:57.647 | Service list printed (see §2.2) |
| 15:51:57.647–15:51:57.660 | `setCharacteristicNotification(..., true)` on 6e400003, 8901, 8905, 8906, 8910 |
| 15:51:57.710 | Connection parameters updated (interval 48.75 ms, latency 0, timeout 5000 ms) |

Log ends here — no reads, no writes, no notifications, no disconnect recorded.

### 2.2 Service discovery (both sessions, identical structure)

From Log3 15:51:57.647 (Session A) and dated log 15:50:00.326 (Session B) —
the same GATT table in both:

- Generic Access (0x1800): Device Name [R] (0x2A00), Appearance [R] (0x2A01)
- Device Information (0x180A): System ID [R] (0x2A23), Model Number String [R]
  (0x2A24), Software Revision String [R] (0x2A28)
- Nordic UART Service (6e400001-b5a3-f393-e0a9-e50e24dcca9e): RX [W WNR]
  (6e400002-…), TX [N] (6e400003-…) + CCCD 0x2902
- Unknown Service (00008900-…): 8901 [N W] + CCCD, 8902 [R], 8903 [R],
  8904 [R], 8905 [N R] + CCCD, 8906 [N R] + CCCD, 8907 [R], 8908 [R],
  8910 [N W] + CCCD

### 2.3 Timeline (Log3–Log6 — connect + read, 93 lines)

Same connect sequence as §2.1 (15:51:54.741–15:51:57.710), then:

| Time | Event |
|---|---|
| 15:52:55.826 | "Reading all characteristics..." |
| 15:52:56.165 | 0x2A00 read → `42-54-44-30-37-33-30-34-35-31-32-47-44-48-43-32-35-30-37-30` = `"BTD07304512GDHC25070"` (20 bytes — truncated, see §5) |
| 15:52:56.312 | 0x2A01 read → `00-00` (Appearance Unknown) |
| 15:52:56.406 | 0x2A23 read → `5F-E8-01-0E-34-34` (System ID = current MAC) |
| 15:52:56.798 | 0x2A24 read → `42-52-31-36-30-31-41` = `"BR1601A"` |
| 15:52:56.896 | 0x2A28 read → `56-65-72-31-2E-30-2E-30-5F-32-35-30-32-32-31` = `"Ver1.0.0_250221"` |
| 15:52:56.994 | 8902 read → `01-1E-E1-00-00-48-00-00-00-24-22-23-25-14-00-00-56-05-58-05` |
| 15:52:57.091 | 8903 read → `0F-75-0F-70-0F-6F-0F-70-0F-6C-0F-70-0F-72-0F-6F-0F-73-0F-6F` |
| 15:52:57.192 | 8904 read → `0F-6F-0F-6E-0F-72-0F-71-0F-72-0F-72-0F-70-0F-72-0F-75-0F-72` |
| 15:52:57.334 | 8905 read → `07-00-00-00-00-00-00-00` |
| 15:52:57.431 | 8906 read → `06-00-00-00-00-00-00` |
| 15:52:57.578 | 8907 read → `FF-FF-FF-FF-FF-FF-FF-FF-FF-FF-FF-FF-FF-FF-FF-FF-FF-FF-FF-FF` |
| 15:52:57.676 | 8908 read → `38-00-00-00-00` |
| 15:52:57.677 | "12 characteristics read" — log ends, no disconnect recorded |

## 3. Session B — `BTD07304512GDHC250706166` (dated logs)

Device: `BTD07304512GDHC250706166`, MAC `E0:FC:01:0E:34:34`, 2026-08-31.

### 3.1 Timeline

| Time | Event |
|---|---|
| 15:49:54.912 | Connecting to `E0:FC:01:0E:34:34`; `connectGatt(autoConnect = false, TRANSPORT_LE, LE 1M)` |
| 15:49:57.424 | CONNECTED (status 0) |
| 15:49:57.446 | Discovering services; ACL_CONNECTED |
| 15:49:59.110 | Connection parameters updated (interval 7.5 ms) |
| 15:50:00.317 | Services discovered, status 0 |
| 15:50:00.326–15:50:00.333 | `setCharacteristicNotification(..., true)` on 6e400003, 8901, 8905, 8906, 8910 |
| 15:50:00.420 | Connection parameters updated (interval 48.75 ms) |
| **15:50:15.890** | **"Beginning reliable write..." — `gatt.beginReliableWrite()`** (see §6) |
| 15:50:19.923 | Requesting connection priority HIGH; parameters updated (interval 15.0 ms) at 15:50:20.285 |
| 15:50:25.839 | "Reading all characteristics..." |
| 15:50:25.915 | 0x2A00 read → `"BTD07304512GDHC25070"` (20 bytes, truncated — same as Session A) |
| 15:50:26.267 | 0x2A01 read → `00-00` |
| 15:50:26.310 | 0x2A23 read → `E0-FC-01-0E-34-34` |
| 15:50:26.390 | 0x2A24 read → `"BR1601A"` |
| 15:50:26.520 | 0x2A28 read → `"Ver1.0.0_250221"` |
| 15:50:26.557 | 8902 read → `01-1F-CE-FC-B3-4D-00-00-00-26-24-25-27-14-00-00-00-00-00-00` |
| 15:50:26.627 | 8903 read → `0F-E7-0F-E4-0F-E6-0F-E7-0F-E5-0F-E5-0F-E7-0F-E5-0F-E4-0F-E2` |
| 15:50:26.702 | 8904 read → `0F-E0-0F-E4-0F-EA-0F-EA-0F-EB-0F-EA-0F-EB-0F-EB-0F-EA-0F-EC` |
| 15:50:26.732 | 8905 read → `07-00-00-00-00-00-00-00` |
| 15:50:26.799 | 8906 read → `06-00-00-00-00-00-00` |
| 15:50:26.898 | 8907 read → `FF-FF-…-FF` (20 bytes) |
| 15:50:26.942 | 8908 read → `00-00-00-00-00` |
| 15:50:26.943 | "12 characteristics read" |
| **15:50:54.817** | **Connection state changed, status 8 → DISCONNECTED; `Error 8 (0x8): GATT CONN TIMEOUT`** (see §6) |
| 15:50:54.901 | ACL_DISCONNECTED broadcast — log ends |

## 4. The two decoded sessions side by side

Decodes use the layouts in `BATTERY-BLE-PROTOCOL.md` §3 (all multi-byte
integers big-endian; cell voltages u16 BE in mV). Raw hex is quoted verbatim
from the logs so every decode can be re-checked.

### 4.1 8902 — pack status (20 bytes)

| Field (8902 offset) | Session A — `…06221` Log3 15:52:56.994 | Session B — `…06166` dated 15:50:26.557 |
|---|---|---|
| Raw | `01-1E-E1-00-00-48-00-00-00-24-22-23-25-14-00-00-56-05-58-05` | `01-1F-CE-FC-B3-4D-00-00-00-26-24-25-27-14-00-00-00-00-00-00` |
| State [0] | 1 = Static | 1 = Static |
| Pack voltage [1:3] | `0x1EE1` = 7905 /100 = **79.05 V** | `0x1FCE` = 8142 /100 = **81.42 V** |
| Pack current [3:5] | `0x0000` = **0.00 A** | `0xFCB3` = −845 /100 = **−8.45 A** (sign convention unresolved — see note below) |
| SOC [5] | `0x48` = **72 %** | `0x4D` = **77 %** |
| SOH [6] | `0x00` = **0 %** | `0x00` = **0 %** |
| Speed [7] | 0 km/h | 0 km/h |
| Unknown [8] | `0x00` | `0x00` |
| MOS temp [9] | `0x24` = **36 °C** | `0x26` = **38 °C** |
| Temp A / B [10], [11] | 34 / 35 °C | 36 / 37 °C |
| Unknown [12] | `0x00` | `0x00` |
| Cell count [13] | `0x14` = **20** | `0x14` = **20** |
| BMS status [14] | 0 = Normal | 0 = Normal |
| Fault flag [15] | 0 → no fault | 0 → no fault |
| Unknown tail [16:19] | `56-05-58-05` | `00-00-00-00` |

Notes:
- **Current sign unresolved.** Session B shows −8.45 A while Static at 81.42 V /
  77 %. The usual BMS convention is negative = charging, but nothing in the
  logs pins the sign down — **guess: charging**. A capture during known
  charging/discharging would settle it.
- **SOH reads 0 in both sessions.** Likely "not reported" rather than a real
  0 % health — **likely**, not confirmed.
- **Bytes 16–19 unknown.** Session A: `56 05 58 05`; Session B: all zero.
  As LE u16s that is 1366 / 1368; as BE u16s 22021 / 22533. No evidence for
  any meaning — do not use.
- **Temp A vs B order unresolved.** Values differ by 1 °C in both sessions,
  so it barely matters.

### 4.2 8903 — cells 1–10 (20 bytes, 10 × u16 BE mV)

| | Session A — Log3 15:52:57.091 | Session B — dated 15:50:26.627 |
|---|---|---|
| Raw | `0F-75-0F-70-0F-6F-0F-70-0F-6C-0F-70-0F-72-0F-6F-0F-73-0F-6F` | `0F-E7-0F-E4-0F-E6-0F-E7-0F-E5-0F-E5-0F-E7-0F-E5-0F-E4-0F-E2` |
| Cells (mV) | 3957, 3952, 3951, 3952, 3948, 3952, 3954, 3951, 3955, 3951 | 4071, 4068, 4070, 4071, 4069, 4069, 4071, 4069, 4068, 4066 |
| Sum | 39.523 V | 40.692 V |

### 4.3 8904 — cells 11–20 (20 bytes, 10 × u16 BE mV)

| | Session A — Log3 15:52:57.192 | Session B — dated 15:50:26.702 |
|---|---|---|
| Raw | `0F-6F-0F-6E-0F-72-0F-71-0F-72-0F-72-0F-70-0F-72-0F-75-0F-72` | `0F-E0-0F-E4-0F-EA-0F-EA-0F-EB-0F-EA-0F-EB-0F-EB-0F-EA-0F-EC` |
| Cells (mV) | 3951, 3950, 3954, 3953, 3954, 3954, 3952, 3954, 3957, 3954 | 4064, 4068, 4074, 4074, 4075, 4074, 4075, 4075, 4074, 4076 |
| Sum | 39.533 V | 40.729 V |

### 4.4 Cell cross-check — 20-cell sum vs pack voltage

| | Session A | Session B |
|---|---|---|
| 8903 + 8904 sum | 39.523 + 39.533 = **79.056 V** | 40.692 + 40.729 = **81.421 V** |
| 8902 pack voltage | 79.05 V | 81.42 V |
| Difference | **Δ 6 mV** | **Δ 1 mV** |

The sums match the pack voltage within a few mV in both sessions — strong
evidence the big-endian cell decode and the 8902 voltage decode are both
correct.

| | Session A | Session B |
|---|---|---|
| Min / max cell | 3948 / 3957 mV | 4064 / 4076 mV |
| Spread (max − min) | 9 mV | 12 mV |
| App's stored "voltage diff" | −9 mV (bug: app stores min − max) | −12 mV |

### 4.5 8905 / 8906 — fault registers

| | Session A — Log3 15:52:57.334 / 15:52:57.431 | Session B — dated 15:50:26.732 / 15:50:26.799 |
|---|---|---|
| 8905 (8 B) | `07-00-00-00-00-00-00-00` | `07-00-00-00-00-00-00-00` |
| 8906 (7 B) | `06-00-00-00-00-00-00` | `06-00-00-00-00-00-00` |
| Fault bits | none set (all fault bytes `0x00`) | none set |

No faults in either session. The fault-bit meanings are decompile-derived
only and were never exercised by a live fault in these logs.

### 4.6 8907 — cells 21–30 (20 bytes)

Both sessions: `FF-FF-…-FF` (Session A Log3 15:52:57.578; Session B dated
15:50:26.898). All `0xFFFF` = absent cells; the app skips them. Consistent
with a 20-cell pack (8902 byte 13 = 20).

### 4.7 8908 — unknown (5 bytes)

| Session A — Log3 15:52:57.676 | Session B — dated 15:50:26.942 |
|---|---|
| `38-00-00-00-00` | `00-00-00-00-00` |

Byte 0 varies (0x38 = 56 vs 0x00), so it is live data, not a constant.
**Guess** (weak): cycle count — but there is no supporting evidence at all.
Bytes 1–4 are zero in both sessions. The app never reads 8908.

### 4.8 Device Info reads (both sessions)

| Char | Session A | Session B |
|---|---|---|
| 0x2A00 Device Name | `"BTD07304512GDHC25070"` (20 bytes — truncated, §5) | `"BTD07304512GDHC25070"` (20 bytes — truncated, §5) |
| 0x2A01 Appearance | `00-00` (Unknown) | `00-00` (Unknown) |
| 0x2A23 System ID | `5F-E8-01-0E-34-34` | `E0-FC-01-0E-34-34` |
| 0x2A24 Model | `"BR1601A"` | `"BR1601A"` |
| 0x2A28 Firmware | `"Ver1.0.0_250221"` | `"Ver1.0.0_250221"` |

## 5. Advertisement / MAC observations from the logs

- **MAC rotation (confirmed across the logs).** Two different MACs for two
  batteries, both ending `0E:34:34`: Session A `5F:E8:01:0E:34:34`,
  Session B `E0:FC:01:0E:34:34`. The BLE clone (`btdump/…/adv.json`, a third
  device `…SZHT250825373`) shows `A0:1D:02:0E:34:34` — same tail. The top
  bytes look random while the low 3 bytes are constant. Either
  resolvable-random / rotating MAC behaviour, or three physical batteries
  sharing a MAC suffix block. Either way: **do not identify a battery by MAC
  alone** — identify by advertised name (`BTD07304512…`, exact match).
- **Name-read truncation quirk (confirmed).** Reading Device Name (0x2A00)
  returns only 20 bytes, `"BTD07304512GDHC25070"`, in both sessions — the full
  name is 25 chars. That is the default ATT MTU (23 → 20-byte payload)
  cutting the read short. The app never reads 0x2A00 (it takes the name from
  the scan result), so it is unaffected — but anyone reading the name over
  GATT must negotiate a larger MTU or use the advertisement instead.
- **System ID = current MAC.** 0x2A23 returns the same MAC the session
  connected to, in both sessions.

## 6. The reliable-write / Error 8 disconnect (Session B only)

Dated log, 15:50:15.890: `"Beginning reliable write..."` —
`gatt.beginReliableWrite()`, with **no following writes and no abort/commit**,
and a disconnect with **Error 8 (GATT CONN TIMEOUT)** at 15:50:54.817
(status 8, `DISCONNECTED`), about 39 s after the reliable write began and
~28 s after the last read completed (15:50:26.943).

No payload was ever sent. Most likely an accidental nRF UI tap, not app
behaviour. No follow-up needed unless it recurs. (Session A has no reliable
write and no disconnect in its logs — Log3–Log6 simply end after
"12 characteristics read" at 15:52:57.677.)

## 7. What the logs do NOT contain

Verified by grep over all 8 files (662 lines total):

- **No writes at all.** Zero `writeCharacteristic` calls, zero write
  responses. In particular: no 17×`0xFF` auth write to 8901, and no command
  writes to 8910 (no Sleep / MOS / buzzer traffic). The battery-switch
  commands are therefore **not** observable in these logs — they come from the
  APK decompile only (see `BATTERY-BLE-PROTOCOL.md` §3.9).
- **No notifications received.** nRF subscribed to notifications on 6e400003,
  8901, 8905, 8906 and 8910 at connect in both sessions, but no
  "Notification received" line appears in any log. So: no 8901 auth reply, no
  fault-register notification, no UART TX traffic — the UART is silent in
  these records.
- **No app traffic.** Nothing in the logs is the Swap Assistant app talking —
  these are manual nRF Connect sessions (connect → discover → subscribe →
  read-all). The app's poll loop, handshake and commands are known only from
  the APK, not from these captures.
- **No cabinet traffic.** No cabinet device, no second BLE device type, no
  network traffic of any kind.
- **No fault ever observed.** Fault flag is 0 and all fault bytes are `0x00`
  in both sessions, so the fault-bit decodes are unexercised by live data.

## 8. How to capture what is still missing

In every case: connect with nRF Connect, keep the log running, do the action,
note the wall-clock time of the action, and save the log.

1. **Observe a real switch command.** Subscribe to 8901/8910 notifications,
   then in Swap Assistant tap the Power Switch / Discharge MOS toggle (note
   the time). Expected: a write to 8910 of `12 01 0B` (on) or `12 01 0A` (off).
2. **Observe the auth handshake.** Capture the moment Swap Assistant
   connects: the 17×`0xFF` write to 8901 and the notification reply (first
   byte should be `0x00` — record the full reply bytes).
3. **Decode 8908.** Read 8908 on several batteries with known cycle counts /
   known states and correlate byte 0 (0x38 vs 0x00 so far).
4. **Confirm the fault-bit meanings.** Trigger a real fault if safe, with
   fault flag set, and record 8905/8906 plus 8902 bytes 14–15.
5. **Settle the current sign.** Record 8902 during known charging and known
   discharging.
6. **Confirm SOH.** Find a battery whose SOH is not 0 (both logs show 0).
7. **Probe the UART.** Write bytes to 6e400002 and watch 6e400003 for a
   response during normal operation.
