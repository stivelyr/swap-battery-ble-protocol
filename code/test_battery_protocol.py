"""Tests for battery_protocol.py using the EXACT bytes from the two nRF
Connect sniffing sessions (LOG-SNIFFING-RECORDS.md §4).

Session A — BTD07304512GDHC250706221, Log3 15:52:56-15:52:57
Session B — BTD07304512GDHC250706166, dated log 15:50:26

Run:  python3 test_battery_protocol.py
"""
import sys
from battery_protocol import (
    auth_payload, is_auth_success, parse_pack_status, parse_cell_block,
    parse_all_cells, cell_stats, parse_faults, command_bytes, power_switch_bytes,
    temp_extreme_max_c, temp_extreme_min_c,
)

# --- Exact log bytes -------------------------------------------------------
# Session A
A_8902 = bytes.fromhex("01-1E-E1-00-00-48-00-00-00-24-22-23-25-14-00-00-56-05-58-05".replace("-", ""))
A_8903 = bytes.fromhex("0F-75-0F-70-0F-6F-0F-70-0F-6C-0F-70-0F-72-0F-6F-0F-73-0F-6F".replace("-", ""))
A_8904 = bytes.fromhex("0F-6F-0F-6E-0F-72-0F-71-0F-72-0F-72-0F-70-0F-72-0F-75-0F-72".replace("-", ""))
A_8905 = bytes.fromhex("07-00-00-00-00-00-00-00".replace("-", ""))
A_8906 = bytes.fromhex("06-00-00-00-00-00-00".replace("-", ""))
A_8907 = bytes([0xFF] * 20)
A_8908 = bytes.fromhex("38-00-00-00-00".replace("-", ""))
# Session B
B_8902 = bytes.fromhex("01-1F-CE-FC-B3-4D-00-00-00-26-24-25-27-14-00-00-00-00-00-00".replace("-", ""))
B_8903 = bytes.fromhex("0F-E7-0F-E4-0F-E6-0F-E7-0F-E5-0F-E5-0F-E7-0F-E5-0F-E4-0F-E2".replace("-", ""))
B_8904 = bytes.fromhex("0F-E0-0F-E4-0F-EA-0F-EA-0F-EB-0F-EA-0F-EB-0F-EB-0F-EA-0F-EC".replace("-", ""))
B_8905 = bytes.fromhex("07-00-00-00-00-00-00-00".replace("-", ""))
B_8906 = bytes.fromhex("06-00-00-00-00-00-00".replace("-", ""))
B_8907 = bytes([0xFF] * 20)
B_8908 = bytes(5)

PASSED = FAILED = 0


def check(name, cond):
    global PASSED, FAILED
    if cond:
        PASSED += 1
        print(f"  PASS  {name}")
    else:
        FAILED += 1
        print(f"  FAIL  {name}")


print("== Session A: 8902 pack status ==")
p = parse_pack_status(A_8902)
check("state Static", p["state"] == "Static")
check("voltage 79.05 V", abs(p["pack_voltage_v"] - 79.05) < 1e-9)
check("current 0.00 A", abs(p["pack_current_a"] - 0.0) < 1e-9)
check("SOC 72%", p["soc_percent"] == 72)
check("SOH 0 (as read)", p["soh_percent"] == 0)
check("speed 0", p["speed_kmh"] == 0)
check("MOS temp 36 C", p["mos_temp_c"] == 36)
check("temp extremes 34/35", (p["temp_extreme_a"], p["temp_extreme_b"]) == (34, 35))
check("cell count 20", p["cell_count"] == 20)
check("BMS Normal", p["bms_status"] == "Normal")
check("no fault", p["fault_present"] is False)
check("unknown tail kept raw", p["unknown_tail"] == bytes.fromhex("56055805"))

print("== Session B: 8902 pack status ==")
p = parse_pack_status(B_8902)
check("state Static", p["state"] == "Static")
check("voltage 81.42 V", abs(p["pack_voltage_v"] - 81.42) < 1e-9)
check("current -8.45 A", abs(p["pack_current_a"] - (-8.45)) < 1e-9)
check("SOC 77%", p["soc_percent"] == 77)
check("MOS temp 38 C", p["mos_temp_c"] == 38)
check("temp extremes 36/37", (p["temp_extreme_a"], p["temp_extreme_b"]) == (36, 37))
check("cell count 20", p["cell_count"] == 20)
check("no fault", p["fault_present"] is False)
check("unknown tail all zero", p["unknown_tail"] == bytes(4))

print("== Cells ==")
cells_a = parse_all_cells(A_8903, A_8904, A_8907)
check("session A: 20 cells", len(cells_a) == 20)
check("session A: first cell 3957 mV", cells_a[0] == 3957)
check("session A: last cell 3954 mV", cells_a[-1] == 3954)
st = cell_stats(cells_a)
check("session A: sum 79.056 V", abs(st["sum_v"] - 79.056) < 1e-9)
check("session A: sum matches pack voltage within 6 mV (integer mV)",
      abs(st["sum_mv"] - 79050) == 6)
check("session A: min/max 3948/3957", (st["min_mv"], st["max_mv"]) == (3948, 3957))
check("session A: spread is max-min = +9 mV (not the app bug)",
      st["spread_mv"] == 9)
cells_b = parse_all_cells(B_8903, B_8904, B_8907)
check("session B: 20 cells", len(cells_b) == 20)
check("session B: first cell 4071 mV", cells_b[0] == 4071)
st = cell_stats(cells_b)
check("session B: sum 81.421 V", abs(st["sum_v"] - 81.421) < 1e-9)
check("session B: sum matches pack voltage within 1 mV (integer mV)",
      abs(st["sum_mv"] - 81420) == 1)
check("session B: min/max 4064/4076", (st["min_mv"], st["max_mv"]) == (4064, 4076))
check("session B: spread +12 mV", st["spread_mv"] == 12)
check("8907 all-FFFF contributes no cells", parse_cell_block(A_8907) == [])
check("wrong-length cell block -> None", parse_cell_block(b"\x00" * 19) is None)
check("wrong-length 8902 -> None", parse_pack_status(b"\x00" * 19) is None)

print("== Fault registers (no faults in either session) ==")
check("session A: no faults", parse_faults(A_8905, A_8906) == [])
check("session B: no faults", parse_faults(B_8905, B_8906) == [])
# Synthetic fault: 8905 byte1 bit2 (charge over-current) + 8906 byte5 bit0
# (cell diff large) + byte6 bit3 (battery lost) — exercises the bit decode.
syn_a = bytes([0x07, 0b00000100, 0, 0, 0, 0, 0, 0])
syn_b = bytes([0x06, 0, 0, 0, 0, 0b00000001, 0b00001000])
check("synthetic faults decode",
      parse_faults(syn_a, syn_b) == ["charge_over_current", "cell_diff_large", "battery_lost"])
check("wrong-length fault regs -> None", parse_faults(b"\x00" * 7, B_8906) is None)
# Fault flag polarity: byte[15]==1 means fault (bytecode-verified).
faulty = bytearray(A_8902)
faulty[15] = 1
check("fault flag byte15==1 -> fault present",
      parse_pack_status(bytes(faulty))["fault_present"] is True)

print("== Auth shape (deep pass: any non-empty reply starting 0x00 passes) ==")
check("auth success: 1-byte [0x00] passes", is_auth_success(bytes([0x00])) is True)
check("auth success: long reply starting 0x00 passes",
      is_auth_success(bytes([0x00]) + bytes(range(1, 100))) is True)
check("auth fail: reply starting 0xFF", is_auth_success(bytes([0xFF, 0x00])) is False)

print("== Temp extremes (deep pass: app shows byte 11 as max, byte 10 as min) ==")
check("session A: displayed max is byte 11 (35)", temp_extreme_max_c(parse_pack_status(A_8902)) == 35)
check("session A: displayed min is byte 10 (34)", temp_extreme_min_c(parse_pack_status(A_8902)) == 34)
check("session B: displayed max/min 37/36",
      (temp_extreme_max_c(parse_pack_status(B_8902)), temp_extreme_min_c(parse_pack_status(B_8902))) == (37, 36))

print("== Fault registers: all 19 bits (deep pass, synthetic — never observed live) ==")
all_a = bytes([0x07, 0b11111100, 0b00001111, 0, 0, 0, 0, 0])
all_b = bytes([0x06, 0, 0, 0, 0, 0b11111111, 0b00001000])
check("all 19 fault codes decode", len(parse_faults(all_a, all_b)) == 19)
check("fault list order is register order",
      parse_faults(all_a, all_b)[0] == "charge_over_current"
      and parse_faults(all_a, all_b)[-1] == "battery_lost")

print("== Auth ==")
check("auth payload is 17 x 0xFF",
      auth_payload() == bytes([0xFF] * 17) and len(auth_payload()) == 17)
check("auth success: reply starting 0x00", is_auth_success(bytes([0x00, 0x01])))
check("auth fail: empty reply", is_auth_success(b"") is False)
check("auth fail: reply starting 0x01", is_auth_success(bytes([0x01])) is False)

print("== 8910 commands ==")
check("Sleep = 10 01 0A", command_bytes("sleep", True) == bytes([0x10, 0x01, 0x0A]))
check("Charge MOS on = 11 01 0B", command_bytes("charge_mos", True) == bytes([0x11, 0x01, 0x0B]))
check("Charge MOS off = 11 01 0A", command_bytes("charge_mos", False) == bytes([0x11, 0x01, 0x0A]))
check("Discharge MOS on = 12 01 0B", command_bytes("discharge_mos", True) == bytes([0x12, 0x01, 0x0B]))
check("Discharge MOS off = 12 01 0A", command_bytes("discharge_mos", False) == bytes([0x12, 0x01, 0x0A]))
check("Buzzer on = 13 01 0B", command_bytes("buzzer", True) == bytes([0x13, 0x01, 0x0B]))
check("Buzzer off = 13 01 0A", command_bytes("buzzer", False) == bytes([0x13, 0x01, 0x0A]))
check("Power switch on = 12 01 0B", power_switch_bytes(True) == bytes([0x12, 0x01, 0x0B]))
check("Power switch off = 12 01 0A", power_switch_bytes(False) == bytes([0x12, 0x01, 0x0A]))

print(f"\n{PASSED} passed, {FAILED} failed")
sys.exit(1 if FAILED else 0)
