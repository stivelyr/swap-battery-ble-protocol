package swap.battery

import android.annotation.SuppressLint
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCallback
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothGattDescriptor
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothProfile
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanResult
import android.content.Context
import android.os.Handler
import android.os.Looper
import java.util.ArrayDeque
import java.util.UUID

/**
 * SKETCH — Android BLE client for the Swap Assistant / Haitai battery
 * (service 0x8900). Not a complete app: it needs an Android app shell
 * (permissions BLUETOOTH_SCAN / BLUETOOTH_CONNECT + location, a UI, and a
 * lifecycle owner). It compiles against the Android SDK; it has NOT been
 * run on a device in this environment.
 *
 * Protocol (see BATTERY-BLE-PROTOCOL.md):
 *  1. Scan, match by EXACT advertised name (e.g. "BTD07304512…").
 *     Do NOT match by MAC — the MAC rotates (tail 0E:34:34 is constant,
 *     top bytes change).
 *  2. connectGatt(TRANSPORT_LE), discoverServices().
 *  3. Handshake: enable notifications on 8901 -> wait 500 ms -> write
 *     17 x 0xFF to 8901 -> wait up to 5 s for an 8901 notification whose
 *     first byte is 0x00. Anything else = auth failure.
 *  4. Poll loop (~1 s): read 8902 -> 8903 -> 8904 -> 8907; if 8902 fault
 *     flag is set, also read 8905 -> 8906.
 *  5. Commands: 3-byte writes to 8910, write-type 2 (WITH response — bytecode-verified), only after handshake.
 *
 * GATT RULE (Android allows only ONE pending GATT operation at a time):
 * every read/write/descriptor-write goes through [GattQueue] and each step
 * waits for its callback before the next starts. Never fire several
 * operations back-to-back — they will be silently dropped.
 *
 * SAFETY: the switch commands cut battery output. `powerSwitch(false)`
 * sends 12 01 0A (discharge MOS off) — the battery stops powering the bike.
 * Only run against your own battery, with the bike safe (not riding, wheel
 * off the ground / on a stand, nobody depending on the output).
 */
@SuppressLint("MissingPermission")
class SwapBatteryBleClient(
    context: Context,
    private val onState: (BatteryState) -> Unit,
    private val onError: (String) -> Unit,
) {
    data class BatteryState(
        val pack: BatteryProtocol.PackStatus?,
        val cellsMv: List<Int>,
        val faults: Set<BatteryProtocol.Fault>,
    )

    private val bluetoothManager =
        context.getSystemService(Context.BLUETOOTH_SERVICE) as BluetoothManager
    private val adapter: BluetoothAdapter? = bluetoothManager.adapter
    private val mainHandler = Handler(Looper.getMainLooper())

    private var gatt: BluetoothGatt? = null
    private var expectedName: String? = null
    private var handshakeDone = false
    private var lastPack: BatteryProtocol.PackStatus? = null
    private var lastCells: List<Int> = emptyList()
    private var lastFaults: Set<BatteryProtocol.Fault> = emptySet()
    private var polling = false

    private val queue = GattQueue()

    // ---- Scan: exact-name match, like the app (ve0.java) ----

    private val scanCallback = object : ScanCallback() {
        override fun onScanResult(callbackType: Int, result: ScanResult) {
            val device = result.device
            if (device.name == expectedName) {
                stopScan()
                connect(device)
            }
        }

        override fun onScanFailed(errorCode: Int) {
            onError("Scan failed: $errorCode")
        }
    }

    fun connectByName(name: String) {
        expectedName = name
        adapter?.bluetoothLeScanner?.startScan(scanCallback)
            ?: onError("Bluetooth not available")
    }

    fun stopScan() {
        adapter?.bluetoothLeScanner?.stopScan(scanCallback)
    }

    // ---- Connect / GATT ----

    private fun connect(device: BluetoothDevice) {
        // TRANSPORT_LE: the 3-arg connectGatt() can pick classic Bluetooth
        // first for a dual-mode module and the UART/8900 service never appears.
        gatt = device.connectGatt(null, false, gattCallback, BluetoothDevice.TRANSPORT_LE)
    }

    private fun characteristic(uuid: String): BluetoothGattCharacteristic? =
        gatt?.getService(UUID.fromString(BatteryProtocol.SERVICE_UUID_8900))
            ?.getCharacteristic(UUID.fromString(uuid))

    private val gattCallback = object : BluetoothGattCallback() {
        override fun onConnectionStateChange(g: BluetoothGatt, status: Int, newState: Int) {
            if (newState == BluetoothProfile.STATE_CONNECTED) {
                g.discoverServices()
            } else if (newState == BluetoothProfile.STATE_DISCONNECTED) {
                handshakeDone = false
                polling = false
                onError("Disconnected (status $status)")
            }
        }

        override fun onServicesDiscovered(g: BluetoothGatt, status: Int) {
            if (status != BluetoothGatt.GATT_SUCCESS) {
                onError("Service discovery failed: $status")
                return
            }
            startHandshake()
        }

        override fun onCharacteristicChanged(
            g: BluetoothGatt,
            characteristic: BluetoothGattCharacteristic,
            value: ByteArray,
        ) {
            // Android 13+ 3-arg overload. The 2-arg overload is intentionally
            // NOT overridden: overriding both can double-handle one batch.
            if (characteristic.uuid.toString()
                    .equals(BatteryProtocol.CHAR_AUTH_8901, ignoreCase = true)
            ) {
                queue.onAuthResponse(value)
            }
        }

        override fun onCharacteristicRead(
            g: BluetoothGatt,
            characteristic: BluetoothGattCharacteristic,
            value: ByteArray,
            status: Int,
        ) {
            queue.onOperationDone()
            if (status == BluetoothGatt.GATT_SUCCESS) handleRead(characteristic.uuid.toString(), value)
        }

        override fun onCharacteristicWrite(
            g: BluetoothGatt,
            characteristic: BluetoothGattCharacteristic,
            status: Int,
        ) {
            queue.onOperationDone()
            if (status != BluetoothGatt.GATT_SUCCESS) onError("Write failed: $status")
        }

        override fun onDescriptorWrite(
            g: BluetoothGatt,
            descriptor: BluetoothGattDescriptor,
            status: Int,
        ) {
            queue.onOperationDone()
            if (status != BluetoothGatt.GATT_SUCCESS) onError("CCCD write failed: $status")
        }
    }

    // ---- Handshake: 8901 notify -> 500 ms -> 17 x 0xFF -> reply 0x00 within 5 s ----

    private fun startHandshake() {
        val auth = characteristic(BatteryProtocol.CHAR_AUTH_8901) ?: run {
            onError("No 8901 characteristic")
            return
        }
        queue.enqueue {
            gatt?.setCharacteristicNotification(auth, true)
            val cccd = auth.getDescriptor(UUID.fromString("00002902-0000-1000-8000-00805f9b34fb"))
            if (cccd != null) {
                gatt?.writeDescriptor(cccd, BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE)
            } else {
                queue.onOperationDone()
            }
        }
        queue.enqueue {
            mainHandler.postDelayed({
                queue.enqueue {
                    gatt?.writeCharacteristic(
                        auth,
                        BatteryProtocol.authPayload(),
                        BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT,
                    )
                }
                queue.waitForAuthResponse(
                    timeoutMs = 5_000,
                    onSuccess = { response ->
                        if (BatteryProtocol.isAuthSuccess(response)) {
                            handshakeDone = true
                            startPolling()
                        } else {
                            onError("Auth failed: invalid response ${response.toHex()}")
                        }
                    },
                    onTimeout = { onError("Auth failed: no 8901 response within 5 s") },
                )
            }, 500)
            // This queued op is done once the delay is scheduled; the auth
            // write is a separate queued op. Without this the queue stalls.
            queue.onOperationDone()
        }
    }

    // ---- Poll loop: 8902 -> 8903 -> 8904 -> 8907 (+ 8905/8906 if fault) ----

    private fun startPolling() {
        polling = true
        pollOnce()
    }

    private fun pollOnce() {
        if (!polling || !handshakeDone) return
        var pack: BatteryProtocol.PackStatus? = null
        var cells: List<Int> = emptyList()
        var faultA: ByteArray? = null
        var faultB: ByteArray? = null

        fun emit() {
            lastPack = pack
            lastCells = cells
            lastFaults = if (pack?.faultPresent == true && faultA != null && faultB != null) {
                BatteryProtocol.parseFaults(faultA!!, faultB!!) ?: emptySet()
            } else emptySet()
            onState(BatteryState(lastPack, lastCells, lastFaults))
            mainHandler.postDelayed({ pollOnce() }, 1_000)
        }

        // Each read is issued inside the queued op, so only one GATT
        // operation is ever pending; onCharacteristicRead completes it.
        fun read(uuid: String, onValue: (ByteArray) -> Unit) {
            val ch = characteristic(uuid) ?: run {
                onError("Missing characteristic $uuid")
                return
            }
            queue.enqueueRead(uuid, onValue) { gatt?.readCharacteristic(ch) }
        }

        read(BatteryProtocol.CHAR_PACK_8902) { bytes ->
            pack = BatteryProtocol.parsePackStatus(bytes)
            read(BatteryProtocol.CHAR_CELLS_8903) { b3 ->
                read(BatteryProtocol.CHAR_CELLS_8904) { b4 ->
                    read(BatteryProtocol.CHAR_CELLS_8907) { b7 ->
                        cells = BatteryProtocol.parseAllCells(b3, b4, b7) ?: emptyList()
                        if (pack?.faultPresent == true) {
                            read(BatteryProtocol.CHAR_FAULT_A_8905) { fa ->
                                faultA = fa
                                read(BatteryProtocol.CHAR_FAULT_B_8906) { fb ->
                                    faultB = fb
                                    emit()
                                }
                            }
                        } else emit()
                    }
                }
            }
        }
    }

    private fun handleRead(uuid: String, value: ByteArray) {
        queue.onReadValue(uuid, value)
    }

    // ---- Commands (8910, write WITH response, write-type 2, only after handshake) ----
    // DEEP PASS correction: the app writes 8910 commands with write-type 2
    // (ff0 bytecode), NOT write-without-response. Fixed from WRITE_TYPE_NO_RESPONSE.

    fun sendCommand(command: BatteryProtocol.BatteryCommand, on: Boolean) {
        if (!handshakeDone) {
            onError("Device not ready — handshake first")
            return
        }
        val cmd = characteristic(BatteryProtocol.CHAR_COMMAND_8910) ?: run {
            onError("No 8910 characteristic")
            return
        }
        val bytes = BatteryProtocol.commandBytes(command, on)
        queue.enqueue {
            gatt?.writeCharacteristic(
                cmd, bytes, BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT, // write-type 2, per ff0 bytecode
            )
        }
    }

    /** Battery switch: discharge MOS / power switch. on=false CUTS OUTPUT. */
    fun powerSwitch(on: Boolean) =
        sendCommand(BatteryProtocol.BatteryCommand.DISCHARGE_MOS, on)

    fun chargeMos(on: Boolean) =
        sendCommand(BatteryProtocol.BatteryCommand.CHARGE_MOS, on)

    fun buzzer(on: Boolean) =
        sendCommand(BatteryProtocol.BatteryCommand.BUZZER, on)

    fun disconnect() {
        polling = false
        stopScan()
        gatt?.disconnect()
        gatt?.close()
        gatt = null
    }

    private fun ByteArray.toHex(): String =
        joinToString("-") { "%02X".format(it) }
}

/**
 * Serialized GATT operation queue: Android allows only ONE pending GATT
 * operation, so each step runs only after the previous one's callback.
 * Reads are delivered through [onReadValue]; the 8901 auth response is
 * delivered through [onAuthResponse].
 */
private class GattQueue {
    private val pending = ArrayDeque<() -> Unit>()
    private var busy = false
    private val readHandlers = mutableMapOf<String, (ByteArray) -> Unit>()
    private var authHandler: ((ByteArray) -> Unit)? = null
    private var authTimeout: Runnable? = null
    private val handler = Handler(Looper.getMainLooper())

    fun enqueue(op: () -> Unit) {
        pending.addLast(op)
        drain()
    }

    fun enqueueRead(uuid: String, onValue: (ByteArray) -> Unit, issueRead: () -> Unit) {
        readHandlers[uuid.lowercase()] = onValue
        enqueue { issueRead() }
    }

    private fun drain() {
        if (busy) return
        val op = pending.removeFirstOrNull() ?: return
        busy = true
        op()
    }

    fun onOperationDone() {
        busy = false
        drain()
    }

    fun onReadValue(uuid: String, value: ByteArray) {
        readHandlers.remove(uuid.lowercase())?.invoke(value)
    }

    fun onAuthResponse(value: ByteArray) {
        authTimeout?.let { handler.removeCallbacks(it) }
        authTimeout = null
        authHandler?.invoke(value)
        authHandler = null
    }

    fun waitForAuthResponse(
        timeoutMs: Long,
        onSuccess: (ByteArray) -> Unit,
        onTimeout: () -> Unit,
    ) {
        authHandler = onSuccess
        val task = Runnable {
            authHandler = null
            onTimeout()
        }
        authTimeout = task
        handler.postDelayed(task, timeoutMs)
    }
}
