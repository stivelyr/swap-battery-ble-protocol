"""Executable mirror of BatteryProtocol.kt (same logic, same constants).

Why two implementations: no Kotlin/Java toolchain is available in this VM,
so the parser is verified here in Python against the exact sniffing-record
bytes. The Kotlin file is the real implementation for an Android app; this
file is the one that was actually executed. Keep them in sync.

Run:  python3 test_battery_protocol.py
"""
import struct

SERVICE_8900 = "00008900-0000-1000-8000-00805f9b34fb"
CHAR_AUTH_8901 = "00008901-0000-1000-8000-00805f9b34fb"
CHAR_PACK_8902 = "00008902-0000-1000-8000-00805f9b34fb"
CHAR_CELLS_8903 = "00008903-0000-1000-8000-00805f9b34fb"
CHAR_CELLS_8904 = "00008904-0000-1000-8000-00805f9b34fb"
CHAR_FAULT_A_8905 = "00008905-0000-1000-8000-00805f9b34fb"
CHAR_FAULT_B_8906 = "00008906-0000-1000-8000-00805f9b34fb"
CHAR_CELLS_8907 = "00008907-0000-1000-8000-00805f9b34fb"
CHAR_UNKNOWN_8908 = "00008908-0000-1000-8000-00805f9b34fb"
CHAR_COMMAND_8910 = "00008910-0000-1000-8000-00805f9b34fb"

STATE_NAMES = {0: "Moving", 1: "Static", 2: "Storage", 3: "NormalSleep", 4: "DeepSleep"}
BMS_STATUS = {0: "Normal", 1: "Under-voltage", 2: "Over-voltage",
              3: "Discharge over-current", 4: "Charge over-current",
              5: "Short circuit", 6: "Low temp", 7: "High temp",
              8: "MOS error", 9: "Cell diff", 10: "Balancing"}


def auth_payload() -> bytes:
    """17 bytes, all 0xFF. No secret, no challenge, no crypto."""
    return bytes([0xFF] * 17)


def is_auth_success(response: bytes) -> bool:
    return len(response) > 0 and response[0] == 0x00


def parse_pack_status(b: bytes):
    """Parse a 20-byte 8902 read. None on wrong length."""
    if len(b) != 20:
        return None
    voltage = struct.unpack_from(">H", b, 1)[0] / 100.0
    current = struct.unpack_from(">h", b, 3)[0] / 100.0
    return {
        "state": STATE_NAMES.get(b[0], "Unknown"),
        "pack_voltage_v": voltage,
        "pack_current_a": current,
        "soc_percent": b[5],
        # SOH reads 0 in both sniffing sessions — likely "not reported".
        "soh_percent": b[6],
        "speed_kmh": b[7],
        "mos_temp_c": struct.unpack_from("b", b, 9)[0],
        # Temp-extreme order: the app displays byte 11 as max, byte 10 as min
    # (bytecode-verified); whether the FIRMWARE puts max in byte 11 is unconfirmed.
        "temp_extreme_a": struct.unpack_from("b", b, 10)[0],
        "temp_extreme_b": struct.unpack_from("b", b, 11)[0],
        "cell_count": b[13],
        "bms_status": BMS_STATUS.get(b[14], "Unknown"),
        # Fault flag: byte[15] == 1 (bytecode-verified; jadx inverts it).
        "fault_present": b[15] == 1,
        # Bytes 16-19: UNKNOWN, never interpreted.
        "unknown_tail": b[16:20],
    }


def parse_cell_block(b: bytes):
    """Parse one 20-byte cell block: 10 x u16 BE mV, skip 0xFFFF."""
    if len(b) != 20:
        return None
    return [v for (v,) in struct.iter_unpack(">H", b) if v != 0xFFFF]


def parse_all_cells(b8903, b8904, b8907):
    a, c, d = parse_cell_block(b8903), parse_cell_block(b8904), parse_cell_block(b8907)
    if a is None or c is None or d is None:
        return None
    return a + c + d


def cell_stats(cells):
    """Correct spread = max - min (NOT the app's min - max bug)."""
    if not cells:
        return None
    return {"min_mv": min(cells), "max_mv": max(cells),
            "spread_mv": max(cells) - min(cells), "sum_mv": sum(cells),
            "sum_v": sum(cells) / 1000.0}


# Fault bits are decompile-derived, NEVER exercised by a live fault
# (fault flag was 0 in both sniffing sessions). Treat as "likely".
_FAULT_A = {  # (byte, bit) -> name, on 8905
    (1, 2): "charge_over_current", (1, 3): "discharge_over_current",
    (1, 4): "short_circuit", (1, 5): "charge_high_temp",
    (1, 6): "discharge_high_temp", (1, 7): "charge_low_temp",
    (2, 0): "discharge_low_temp", (2, 1): "charge_mos_bad",
    (2, 2): "discharge_mos_bad", (2, 3): "internal_comm_error",
}
_FAULT_B = {  # (byte, bit) -> name, on 8906
    (5, 0): "cell_diff_large", (5, 1): "total_over_voltage",
    (5, 2): "total_under_voltage", (5, 3): "ultra_high_temp",
    (5, 4): "mos_high_temp", (5, 5): "env_low_temp",
    (5, 6): "env_high_temp", (5, 7): "cell_fail",
    (6, 3): "battery_lost",
}


def parse_faults(reg_a: bytes, reg_b: bytes):
    """Decode fault registers. Only meaningful when 8902 fault flag is set."""
    if len(reg_a) != 8 or len(reg_b) != 7:
        return None
    out = []
    for (byte, bit), name in _FAULT_A.items():
        if (reg_a[byte] >> bit) & 1:
            out.append(name)
    for (byte, bit), name in _FAULT_B.items():
        if (reg_b[byte] >> bit) & 1:
            out.append(name)
    return out


# 8910 commands: 3 bytes, write WITH response (write-type 2, bytecode-verified;
# corrected in the deep pass — earlier versions said write-without-response).
# 0x0A = off, 0x0B = on.
COMMANDS = {"sleep": 0x10, "charge_mos": 0x11, "discharge_mos": 0x12, "buzzer": 0x13}


def command_bytes(command: str, on: bool) -> bytes:
    cid = COMMANDS[command]
    third = 0x0A if command == "sleep" else (0x0B if on else 0x0A)
    return bytes([cid, 0x01, third])


def power_switch_bytes(on: bool) -> bytes:
    """The battery switch: discharge MOS / power switch on/off."""
    return command_bytes("discharge_mos", on)


def temp_extreme_max_c(pack):
    """Max temp as the app displays it: 8902 byte 11 (see temp_extreme note)."""
    return pack["temp_extreme_b"]


def temp_extreme_min_c(pack):
    """Min temp as the app displays it: 8902 byte 10."""
    return pack["temp_extreme_a"]
