package swap.battery

/**
 * Pure, dependency-free parser for the Swap Assistant / Haitai battery BLE
 * protocol (custom service 0x8900).
 *
 * Source: reverse-engineered from Swap Assistant v1.33.0
 * (com.hinergi.swap.op) and the nRF Connect sniffing records — see
 * BATTERY-BLE-PROTOCOL.md and LOG-SNIFFING-RECORDS.md in the repo root.
 * Standalone work — not related to any other app.
 *
 * Conventions (confirmed):
 * - All multi-byte integers are BIG-ENDIAN.
 * - Cell voltages are u16 big-endian, millivolts; 0xFFFF = absent cell.
 * - 8902 fault flag: byte[15] == 1 means a fault is present (verified against
 *   Dalvik bytecode — the jadx decompile inverts this condition).
 *
 * QUIRKS (do not copy the app's bugs):
 * - Cell spread is max - min. The app stores min - max (always <= 0), so its
 *   "> 100 mV" warning can never fire. This parser returns the correct
 *   max - min value.
 * - "Power Switch" and "Discharge MOS" send byte-identical commands
 *   (12 01 0B / 12 01 0A). They are aliases for one function unless the
 *   firmware is proven to distinguish them by a live capture.
 *
 * UNKNOWNS (marked, never guessed):
 * - 8908 (5 bytes): never read by the app; byte 0 varies (0x38 vs 0x00).
 *   Possibly cycle count — no evidence. Not decoded here.
 * - 8902 bytes 16-19: unknown (`56 05 58 05` in one session, all zero in
 *   the other). Exposed raw as [unknownTail], never interpreted.
 * - 8902 byte 6 (SOH) reads 0 in both sniffing sessions — likely
 *   "not reported", not a real 0% health. Exposed as-is.
 * - Pack current sign convention unresolved: negative may mean charging,
 *   but nothing pins it down. Exposed as the signed raw value.
 * - Temp extremes byte order (min, max) vs (max, min) unresolved.
 *   Exposed as tempExtremeA / tempExtremeB, in byte order.
 *   DEEP PASS: the app displays byte 11 as max and byte 10 as min
 *   (p70 formats (byte11, byte10) as Max/Min — bytecode-verified), so
 *   tempExtremeMaxC()/tempExtremeMinC() follow the app's convention.
 *   Whether the FIRMWARE actually puts max in byte 11 is unconfirmed.
 * - DEEP PASS (corrected): all writes in the app are WITH response
 *   (write-type 2, ff0 bytecode) — the 8901 auth write and the 8910
 *   commands. Earlier versions of this file said write-without-response.
 * - DEEP PASS: the debug screen swaps the voltage-extreme labels
 *   (aa0.o = min cell mV shown under "max", aa0.p = max shown under
 *   "min") — an app display bug, NOT reproduced here: cellStats()
 *   returns the correct min/max.
 */
object BatteryProtocol {

    // ---- UUIDs (16-bit form; full form 0000XXXX-0000-1000-8000-00805f9b34fb) ----
    const val SERVICE_UUID_8900 = "00008900-0000-1000-8000-00805f9b34fb"
    const val CHAR_AUTH_8901 = "00008901-0000-1000-8000-00805f9b34fb"
    const val CHAR_PACK_STATUS_8902 = "00008902-0000-1000-8000-00805f9b34fb"
    const val CHAR_CELLS_1_10_8903 = "00008903-0000-1000-8000-00805f9b34fb"
    const val CHAR_CELLS_11_20_8904 = "00008904-0000-1000-8000-00805f9b34fb"
    const val CHAR_FAULT_A_8905 = "00008905-0000-1000-8000-00805f9b34fb"
    const val CHAR_FAULT_B_8906 = "00008906-0000-1000-8000-00805f9b34fb"
    const val CHAR_CELLS_21_30_8907 = "00008907-0000-1000-8000-00805f9b34fb"
    const val CHAR_UNKNOWN_8908 = "00008908-0000-1000-8000-00805f9b34fb"
    const val CHAR_COMMAND_8910 = "00008910-0000-1000-8000-00805f9b34fb"

    const val UART_SERVICE = "6e400001-b5a3-f393-e0a9-e50e24dcca9e"
    const val UART_RX = "6e400002-b5a3-f393-e0a9-e50e24dcca9e"
    const val UART_TX = "6e400003-b5a3-f393-e0a9-e50e24dcca9e"

    /** The auth payload: 17 bytes, all 0xFF. There is no secret, no challenge,
     *  no crypto — anyone who can connect can authenticate. */
    fun authPayload(): ByteArray = ByteArray(17) { 0xFF.toByte() }

    /** Success = response non-empty AND byte[0] == 0x00 (app: cg3). */
    fun isAuthSuccess(response: ByteArray): Boolean =
        response.isNotEmpty() && response[0] == 0.toByte()

    // ---- 8902 pack status (20 bytes) ----

    enum class BatteryState(val code: Int) {
        MOVING(0), STATIC(1), STORAGE(2), NORMAL_SLEEP(3), DEEP_SLEEP(4), UNKNOWN(-1);

        companion object {
            fun from(code: Int): BatteryState =
                values().firstOrNull { it.code == code } ?: UNKNOWN
        }
    }

    enum class BmsStatus(val code: Int, val label: String) {
        NORMAL(0, "Normal"),
        UNDER_VOLTAGE(1, "Under-voltage"),
        OVER_VOLTAGE(2, "Over-voltage"),
        DISCHARGE_OVER_CURRENT(3, "Discharge over-current"),
        CHARGE_OVER_CURRENT(4, "Charge over-current"),
        SHORT_CIRCUIT(5, "Short circuit"),
        LOW_TEMP(6, "Low temp"),
        HIGH_TEMP(7, "High temp"),
        MOS_ERROR(8, "MOS error"),
        CELL_DIFF(9, "Cell diff"),
        BALANCING(10, "Balancing"),
        UNKNOWN(-1, "Unknown");

        companion object {
            fun from(code: Int): BmsStatus =
                values().firstOrNull { it.code == code } ?: UNKNOWN
        }
    }

    data class PackStatus(
        val state: BatteryState,
        /** Volts. */
        val packVoltageV: Double,
        /** Amps, signed. Sign convention unresolved (negative may = charging). */
        val packCurrentA: Double,
        /** State of charge, %. */
        val socPercent: Int,
        /** State of health, %. Reads 0 in both sniffing sessions — likely "not reported". */
        val sohPercent: Int,
        val speedKmh: Int,
        val mosTempC: Int,
        /** Temp extreme A, °C (min/max order unresolved). */
        val tempExtremeA: Int,
        /** Temp extreme B, °C (min/max order unresolved). */
        val tempExtremeB: Int,
        val cellCount: Int,
        val bmsStatus: BmsStatus,
        /** True when byte[15] == 1. */
        val faultPresent: Boolean,
        /** Bytes 16-19, raw. UNKNOWN — never interpreted. */
        val unknownTail: ByteArray,
    ) {
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is PackStatus) return false
            return state == other.state && packVoltageV == other.packVoltageV &&
                packCurrentA == other.packCurrentA && socPercent == other.socPercent &&
                sohPercent == other.sohPercent && speedKmh == other.speedKmh &&
                mosTempC == other.mosTempC && tempExtremeA == other.tempExtremeA &&
                tempExtremeB == other.tempExtremeB && cellCount == other.cellCount &&
                bmsStatus == other.bmsStatus && faultPresent == other.faultPresent &&
                unknownTail.contentEquals(other.unknownTail)
        }

        override fun hashCode(): Int {
            var r = state.hashCode()
            r = 31 * r + packVoltageV.hashCode()
            r = 31 * r + packCurrentA.hashCode()
            r = 31 * r + socPercent
            r = 31 * r + sohPercent
            r = 31 * r + speedKmh
            r = 31 * r + mosTempC
            r = 31 * r + tempExtremeA
            r = 31 * r + tempExtremeB
            r = 31 * r + cellCount
            r = 31 * r + bmsStatus.hashCode()
            r = 31 * r + faultPresent.hashCode()
            r = 31 * r + unknownTail.contentHashCode()
            return r
        }
    }

    /** Parse a 20-byte 8902 read. Returns null on wrong length. */
    fun parsePackStatus(bytes: ByteArray): PackStatus? {
        if (bytes.size != 20) return null
        val u16 = { off: Int -> ((bytes[off].toInt() and 0xFF) shl 8) or (bytes[off + 1].toInt() and 0xFF) }
        val i16 = { off: Int ->
            val v = u16(off)
            if (v >= 0x8000) v - 0x10000 else v
        }
        return PackStatus(
            state = BatteryState.from(bytes[0].toInt() and 0xFF),
            packVoltageV = u16(1) / 100.0,
            packCurrentA = i16(3) / 100.0,
            socPercent = bytes[5].toInt() and 0xFF,
            sohPercent = bytes[6].toInt() and 0xFF,
            speedKmh = bytes[7].toInt() and 0xFF,
            mosTempC = bytes[9].toInt(), // signed byte, °C
            tempExtremeA = bytes[10].toInt(),
            tempExtremeB = bytes[11].toInt(),
            cellCount = bytes[13].toInt() and 0xFF,
            bmsStatus = BmsStatus.from(bytes[14].toInt() and 0xFF),
            faultPresent = (bytes[15].toInt() and 0xFF) == 1,
            unknownTail = bytes.copyOfRange(16, 20),
        )
    }

    // ---- Cells: 8903 (cells 1-10), 8904 (11-20), 8907 (21-30) ----

    /** Parse one 20-byte cell block: 10 x u16 BE, millivolts; 0xFFFF skipped.
     *  Returns the present cells in order. Null on wrong length. */
    fun parseCellBlock(bytes: ByteArray): List<Int>? {
        if (bytes.size != 20) return null
        val out = ArrayList<Int>(10)
        for (i in 0 until 10) {
            val v = ((bytes[i * 2].toInt() and 0xFF) shl 8) or (bytes[i * 2 + 1].toInt() and 0xFF)
            if (v != 0xFFFF) out.add(v)
        }
        return out
    }

    /** All cells from the three blocks, in order (8903 + 8904 + 8907). */
    fun parseAllCells(block8903: ByteArray, block8904: ByteArray, block8907: ByteArray): List<Int>? {
        val a = parseCellBlock(block8903) ?: return null
        val b = parseCellBlock(block8904) ?: return null
        val c = parseCellBlock(block8907) ?: return null
        return a + b + c
    }

    data class CellStats(val minMv: Int, val maxMv: Int, val spreadMv: Int, val sumMv: Int) {
        /** Pack voltage implied by the cells, volts. */
        val sumVolts: Double get() = sumMv / 1000.0
    }

    /** Temp extremes as the app displays them: byte 11 = max, byte 10 = min
     *  (p70 formats (byte11, byte10) as Max/Min — bytecode-verified).
     *  Firmware truth (does the BMS really put max in byte 11?) unconfirmed. */
    fun tempExtremeMaxC(pack: PackStatus): Int = pack.tempExtremeB
    fun tempExtremeMinC(pack: PackStatus): Int = pack.tempExtremeA

    /** Correct spread = max - min (NOT the app's min - max bug). Null if empty. */
    fun cellStats(cells: List<Int>): CellStats? {
        if (cells.isEmpty()) return null
        val min = cells.minOrNull()!!
        val max = cells.maxOrNull()!!
        return CellStats(min, max, max - min, cells.sum())
    }

    // ---- Fault registers: 8905 (8 bytes), 8906 (7 bytes) ----
    // Bit meanings are decompile-derived and were NEVER exercised by a live
    // fault in the sniffing records (fault flag was 0 in both sessions).
    // Treat as "likely", not confirmed.

    enum class Fault(val code: String) {
        CHARGE_OVER_CURRENT("charge_over_current"),
        DISCHARGE_OVER_CURRENT("discharge_over_current"),
        SHORT_CIRCUIT("short_circuit"),
        CHARGE_HIGH_TEMP("charge_high_temp"),
        DISCHARGE_HIGH_TEMP("discharge_high_temp"),
        CHARGE_LOW_TEMP("charge_low_temp"),
        DISCHARGE_LOW_TEMP("discharge_low_temp"),
        CHARGE_MOS_BAD("charge_mos_bad"),
        DISCHARGE_MOS_BAD("discharge_mos_bad"),
        INTERNAL_COMM_ERROR("internal_comm_error"),
        CELL_DIFF_LARGE("cell_diff_large"),
        TOTAL_OVER_VOLTAGE("total_over_voltage"),
        TOTAL_UNDER_VOLTAGE("total_under_voltage"),
        ULTRA_HIGH_TEMP("ultra_high_temp"),
        MOS_HIGH_TEMP("mos_high_temp"),
        ENV_LOW_TEMP("env_low_temp"),
        ENV_HIGH_TEMP("env_high_temp"),
        CELL_FAIL("cell_fail"),
        BATTERY_LOST("battery_lost"),
    }

    private fun bitSet(bytes: ByteArray, byteIndex: Int, bit: Int): Boolean {
        if (byteIndex >= bytes.size) return false
        return ((bytes[byteIndex].toInt() and 0xFF) shr bit) and 1 == 1
    }

    /**
     * Decode fault registers. Only call when 8902 fault flag is set — the app
     * reads 8905/8906 only then. Returns null on wrong lengths.
     * Byte 0 of each register is unknown (0x07 / 0x06 in both sessions).
     */
    fun parseFaults(regA8905: ByteArray, regB8906: ByteArray): Set<Fault>? {
        if (regA8905.size != 8 || regB8906.size != 7) return null
        val out = linkedSetOf<Fault>()
        if (bitSet(regA8905, 1, 2)) out.add(Fault.CHARGE_OVER_CURRENT)
        if (bitSet(regA8905, 1, 3)) out.add(Fault.DISCHARGE_OVER_CURRENT)
        if (bitSet(regA8905, 1, 4)) out.add(Fault.SHORT_CIRCUIT)
        if (bitSet(regA8905, 1, 5)) out.add(Fault.CHARGE_HIGH_TEMP)
        if (bitSet(regA8905, 1, 6)) out.add(Fault.DISCHARGE_HIGH_TEMP)
        if (bitSet(regA8905, 1, 7)) out.add(Fault.CHARGE_LOW_TEMP)
        if (bitSet(regA8905, 2, 0)) out.add(Fault.DISCHARGE_LOW_TEMP)
        if (bitSet(regA8905, 2, 1)) out.add(Fault.CHARGE_MOS_BAD)
        if (bitSet(regA8905, 2, 2)) out.add(Fault.DISCHARGE_MOS_BAD)
        if (bitSet(regA8905, 2, 3)) out.add(Fault.INTERNAL_COMM_ERROR)
        if (bitSet(regB8906, 5, 0)) out.add(Fault.CELL_DIFF_LARGE)
        if (bitSet(regB8906, 5, 1)) out.add(Fault.TOTAL_OVER_VOLTAGE)
        if (bitSet(regB8906, 5, 2)) out.add(Fault.TOTAL_UNDER_VOLTAGE)
        if (bitSet(regB8906, 5, 3)) out.add(Fault.ULTRA_HIGH_TEMP)
        if (bitSet(regB8906, 5, 4)) out.add(Fault.MOS_HIGH_TEMP)
        if (bitSet(regB8906, 5, 5)) out.add(Fault.ENV_LOW_TEMP)
        if (bitSet(regB8906, 5, 6)) out.add(Fault.ENV_HIGH_TEMP)
        if (bitSet(regB8906, 5, 7)) out.add(Fault.CELL_FAIL)
        if (bitSet(regB8906, 6, 3)) out.add(Fault.BATTERY_LOST)
        return out
    }

    // ---- 8910 commands (3-byte write WITH response, write-type 2) ----
    // Command IDs 0x10-0x13, second byte always 0x01, third byte 0x0A = off,
    // 0x0B = on (an enum, not a boolean). Only valid after a successful
    // 8901 handshake, otherwise the app throws "Device not ready".

    enum class BatteryCommand(val id: Int, val label: String) {
        SLEEP(0x10, "Sleep"),            // fixed payload, no on/off; no caller found in the app
        CHARGE_MOS(0x11, "Charge MOS"),
        DISCHARGE_MOS(0x12, "Discharge MOS / Power Switch"),
        BUZZER(0x13, "Buzzer"),
    }

    /** Build a 3-byte command. Sleep ignores [on] (always 0x0A). */
    fun commandBytes(command: BatteryCommand, on: Boolean): ByteArray =
        byteArrayOf(
            command.id.toByte(),
            0x01,
            if (command == BatteryCommand.SLEEP) 0x0A else if (on) 0x0B else 0x0A,
        )

    /** The battery switch: discharge MOS / power switch on/off. */
    fun powerSwitchBytes(on: Boolean): ByteArray =
        commandBytes(BatteryCommand.DISCHARGE_MOS, on)
}
