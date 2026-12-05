# Working code — Swap Assistant / Haitai battery BLE protocol

Standalone implementation of the reverse-engineered battery protocol
(service 0x8900). See `../BATTERY-BLE-PROTOCOL.md` for the full protocol
and `../LOG-SNIFFING-RECORDS.md` for the sniffing records the tests use.

## Files

| File | What it is |
|---|---|
| `BatteryProtocol.kt` | Pure, dependency-free Kotlin parser: 8902 pack status, 8903/8904/8907 cells, 8905/8906 fault decode, 8910 command builders, 8901 auth payload. No Android imports — drop it into any Kotlin/JVM project. |
| `battery_protocol.py` | Executable mirror of the Kotlin parser (same logic, same constants). |
| `test_battery_protocol.py` | Tests for the Python mirror, using the exact log bytes from the two sniffing sessions. |
| `SwapBatteryBleClient.kt` | Android BLE client sketch (scan by exact name, TRANSPORT_LE connect, 8901 handshake, ~1 s poll loop, 8910 command writes, serialized GATT queue). Needs an Android app shell — see below. |

## What was actually run vs. what is a sketch

- **Executed and passing: the Python mirror — 55/55 tests.**
  No Kotlin/Java toolchain is available in this VM, so the Kotlin files
  could not be compiled or run here. The Python implementation mirrors the
  Kotlin line-for-line (same offsets, same big-endian reads, same command
  bytes) and is verified against the exact sniffing-record bytes:
  Session A 79.05 V / 72% / 20 cells summing to 79.056 V, Session B
  81.42 V / 77% / −8.45 A. If you can compile Kotlin, port the test vectors
  in `test_battery_protocol.py` to a JUnit test for `BatteryProtocol.kt` —
  they are written to transfer 1:1.
- **Sketch, not run on a device: `SwapBatteryBleClient.kt`.** It compiles
  against the Android SDK in principle (no Android SDK here to check it
  against) and has never connected to a real battery. Treat it as a
  starting point, not a finished client. Two things to double-check when
  wiring it into an app: the `BluetoothGattCallback` overloads for your
  target SDK (the 3-arg `onCharacteristicChanged` is Android 13+), and the
  CCCD write for 8901 notifications.

## Run the tests

```sh
cd code
python3 test_battery_protocol.py
# 63 passed, 0 failed
```

Requires only Python 3 (no dependencies).

## Use the client (Android)

```kotlin
val client = SwapBatteryBleClient(context,
    onState = { state ->
        // state.pack: PackStatus? (voltage, current, SOC, temps, fault flag)
        // state.cellsMv: List<Int> (cell voltages, mV)
        // state.faults: Set<BatteryProtocol.Fault>
    },
    onError = { message -> /* show it */ },
)
client.connectByName("BTD07304512GDHC250706221") // exact name, never a MAC
// …after handshake + polling starts…
client.powerSwitch(true)   // discharge MOS on  (12 01 0B)
client.chargeMos(true)     // charge MOS on     (11 01 0B)
client.buzzer(true)        // buzzer on         (13 01 0B)
client.disconnect()
```

Required permissions: `BLUETOOTH_SCAN`, `BLUETOOTH_CONNECT` (+ location on
older Android). The client itself does not request them.

## ⚠️ Safety warning

The switch commands are real and immediate:

- `powerSwitch(false)` sends `12 01 0A` — **discharge MOS off, battery
  output stops**. The bike loses power.
- `chargeMos(false)` sends `11 01 0A` — charging stops.
- `Sleep` (`10 01 0A`) puts the BMS to sleep; no caller for it was found
  in the app.

Only run this against **your own battery**, with the bike safe (not riding,
on a stand, nobody depending on the output). Never send commands to a
battery you do not own — the 8901 "auth" is 17 bytes of `0xFF` with no
secret, so anyone in BLE range who can connect can authenticate and switch
the battery.

## Unknowns — not guessed in code

- **8908** (5 bytes): never read by the app; byte 0 varies (0x38 vs 0x00).
  Possibly cycle count — no evidence. Not decoded.
- **8902 bytes 16–19**: unknown (`56 05 58 05` vs all zero). Exposed raw.
- **Current sign**: negative may mean charging — unresolved.
- **SOH**: reads 0 in both sessions — likely "not reported".
- **Temp extreme order**: (min, max) vs (max, min) unresolved — byte order.
- **Fault bits**: decompile-derived, never exercised by a live fault.
- **Power Switch vs Discharge MOS**: byte-identical commands; the firmware
  may or may not distinguish them.

## Deep pass (2026-12-05) corrections

- **Write type corrected:** all app writes (8901 auth and 8910 commands) are
  write-type 2 (WITH response), verified in Dalvik bytecode (`ff0`). Earlier
  versions of this code and the reports said write-without-response. The
  command bytes are unchanged; `SwapBatteryBleClient` now uses
  `WRITE_TYPE_DEFAULT` for 8910 commands.
- **Temp extremes:** the app displays 8902 byte 11 as max and byte 10 as min
  (bytecode-verified); `tempExtremeMaxC()` / `tempExtremeMinC()` follow that
  convention. Whether the firmware really puts max in byte 11 is unconfirmed.
- **Voltage extremes swapped on the debug screen** (app display bug): the
  app's state object holds min in `aa0.o` and max in `aa0.p` but formats them
  as Max/Min in that order — the screen shows min under "max". The parser
  does NOT reproduce this bug; `cellStats()` returns the correct min/max.
- **Auth failure:** no retry and no automatic disconnect in the app — the
  connection state becomes Error and the user must reconnect manually.
- 8908 and 8902 bytes 16–19 remain unknown (no code path, DTO field, or
  arithmetic in the APK produces or consumes them); see the protocol report.
