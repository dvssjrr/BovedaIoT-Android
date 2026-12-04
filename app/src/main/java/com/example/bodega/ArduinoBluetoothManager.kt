package com.example.bodega

import android.annotation.SuppressLint
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothSocket
import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import java.io.BufferedReader
import java.io.InputStreamReader
import java.io.OutputStream
import java.net.HttpURLConnection
import java.net.URL
import java.util.UUID

enum class EstadoConexion {
    DESCONECTADO_FAILSAFE,
    CONECTANDO,
    CONECTADO_SEGURO,
    RECONECTANDO
}

class ArduinoBluetoothManager(
    private val context: Context,
    private val vaultSecurity: VaultSecurity
) {
    companion object {
        private val SPP_UUID: UUID = UUID.fromString("00001101-0000-1000-8000-00805F9B34FB")
    }

    private val bluetoothManager = context.getSystemService(Context.BLUETOOTH_SERVICE) as BluetoothManager
    private val bluetoothAdapter: BluetoothAdapter? = bluetoothManager.adapter

    private var socket: BluetoothSocket? = null
    private var outputStream: OutputStream? = null
    private var secuenciaComando: Long = 1L

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var jobLectura: Job? = null
    private var jobSupervision: Job? = null

    private var dispositivoObjetivo: BluetoothDevice? = null
    private var reconexionHabilitada = true

    private val _estadoConexion = MutableStateFlow(EstadoConexion.DESCONECTADO_FAILSAFE)
    val estadoConexion: StateFlow<EstadoConexion> = _estadoConexion

    private val _historialEventos = MutableStateFlow<List<String>>(
        listOf("[INIT] Sistema en bloqueo Fail-Safe por defecto (ISO 27400)")
    )
    val historialEventos: StateFlow<List<String>> = _historialEventos

    private val _monitoreoContinuo = MutableStateFlow(true)
    val monitoreoContinuo: StateFlow<Boolean> = _monitoreoContinuo

    fun setMonitoreoContinuo(activo: Boolean) {
        _monitoreoContinuo.value = activo
        registrarEvento(
            if (activo) "[ENERGIA] Monitoreo continuo activado"
            else "[ENERGIA] Modo ahorro de bateria activo"
        )
    }

    private fun registrarEvento(texto: String) {
        _historialEventos.value = (listOf(texto) + _historialEventos.value).take(30)
    }

    @SuppressLint("MissingPermission")
    fun buscarDispositivoEmparejado(nombrePrefijo: String = "HC-05"): BluetoothDevice? {
        return bluetoothAdapter?.bondedDevices?.firstOrNull {
            it.name?.contains(nombrePrefijo, ignoreCase = true) == true
        }
    }

    @SuppressLint("MissingPermission")
    fun conectar(device: BluetoothDevice) {
        dispositivoObjetivo = device
        reconexionHabilitada = true
        iniciarConexionInterna(device)
    }

    @SuppressLint("MissingPermission")
    private fun iniciarConexionInterna(device: BluetoothDevice) {
        scope.launch {
            _estadoConexion.value = EstadoConexion.CONECTANDO
            try {
                cerrarRecursosSocket()
                bluetoothAdapter?.cancelDiscovery()

                val tmpSocket = device.createRfcommSocketToServiceRecord(SPP_UUID)
                tmpSocket.connect()

                socket = tmpSocket
                outputStream = tmpSocket.outputStream
                secuenciaComando = 1L
                _estadoConexion.value = EstadoConexion.CONECTADO_SEGURO
                registrarEvento("[BT] Conectado de forma segura a ${device.name}")

                iniciarBucleRecepcion(tmpSocket)
                iniciarLatidoYReconexion()
                sincronizarColaExternaSiHayRed()
            } catch (e: Exception) {
                activarContingenciaFailSafe("Fallo enlace BT: ${e.message ?: "Desconectado"}")
                programarReconexionAutomatica()
            }
        }
    }

    private fun iniciarBucleRecepcion(activeSocket: BluetoothSocket) {
        jobLectura?.cancel()
        jobLectura = scope.launch {
            try {
                val reader = BufferedReader(InputStreamReader(activeSocket.inputStream, Charsets.UTF_8))
                while (isActive && activeSocket.isConnected) {
                    val linea = reader.readLine() ?: break
                    val paqueteValido = vaultSecurity.validarYParsearPaquete(linea)
                    if (paqueteValido != null) {
                        val (tipo, _, payload) = paqueteValido
                        val mensaje = "[BT][$tipo] $payload"
                        registrarEvento(mensaje)
                        vaultSecurity.encolarEventoOffline("Bluetooth", mensaje)
                        sincronizarColaExternaSiHayRed()
                    } else {
                        registrarEvento("[ALERTA ISO] Trama descartada por fallo de integridad")
                    }
                }
            } catch (_: Exception) {
                if (isActive) {
                    activarContingenciaFailSafe("Perdida de comunicacion serial")
                    programarReconexionAutomatica()
                }
            }
        }
    }

    private fun iniciarLatidoYReconexion() {
        jobSupervision?.cancel()
        jobSupervision = scope.launch {
            while (isActive) {
                delay(8000L)
                if (_monitoreoContinuo.value && _estadoConexion.value == EstadoConexion.CONECTADO_SEGURO) {
                    enviarComandoSeguro("PING")
                }
            }
        }
    }

    private fun programarReconexionAutomatica() {
        if (!reconexionHabilitada) return
        val device = dispositivoObjetivo ?: return
        scope.launch {
            _estadoConexion.value = EstadoConexion.RECONECTANDO
            delay(4000L)
            if (reconexionHabilitada && _estadoConexion.value != EstadoConexion.CONECTADO_SEGURO) {
                iniciarConexionInterna(device)
            }
        }
    }

    fun enviarComandoSeguro(accion: String): Boolean {
        if (_estadoConexion.value != EstadoConexion.CONECTADO_SEGURO || outputStream == null) {
            activarContingenciaFailSafe("Envio bloqueado: enlace inactivo")
            vaultSecurity.encolarEventoOffline("FailSafe", "Comando bloqueado: $accion")
            return false
        }

        return try {
            val trama = vaultSecurity.construirPaqueteSeguro("CMD", secuenciaComando++, accion)
            outputStream?.write(trama.toByteArray(Charsets.UTF_8))
            outputStream?.flush()
            if (accion != "PING") {
                registrarEvento("[TX] Comando enviado: $accion")
            }
            true
        } catch (_: Exception) {
            activarContingenciaFailSafe("Error al transmitir por serial")
            programarReconexionAutomatica()
            false
        }
    }

    private fun activarContingenciaFailSafe(motivo: String) {
        _estadoConexion.value = EstadoConexion.DESCONECTADO_FAILSAFE
        registrarEvento("[FAIL-SAFE] $motivo")
    }

    fun sincronizarColaExternaSiHayRed(endpointUrl: String = "https://boveda-iot.inacap.local/api/eventos") {
        scope.launch {
            if (!hayInternetDisponible()) return@launch
            val pendientes = vaultSecurity.obtenerEventosPendientes()
            if (pendientes.isEmpty()) return@launch

            try {
                val url = URL(endpointUrl)
                val conn = (url.openConnection() as HttpURLConnection).apply {
                    requestMethod = "POST"
                    connectTimeout = 5000
                    readTimeout = 5000
                    setRequestProperty("Content-Type", "application/json; charset=UTF-8")
                    doOutput = true
                }
                val payloadJson = pendientes.joinToString(prefix = "[", postfix = "]") { it.toString() }
                conn.outputStream.use { it.write(payloadJson.toByteArray(Charsets.UTF_8)) }

                if (conn.responseCode in 200..299) {
                    vaultSecurity.limpiarColaOffline()
                    registrarEvento("[SYNC] ${pendientes.size} eventos sincronizados con servidor externo")
                }
                conn.disconnect()
            } catch (_: Exception) {
            }
        }
    }

    private fun hayInternetDisponible(): Boolean {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        val network = cm.activeNetwork ?: return false
        val caps = cm.getNetworkCapabilities(network) ?: return false
        return caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
    }

    private fun cerrarRecursosSocket() {
        try {
            outputStream?.close()
            socket?.close()
        } catch (_: Exception) {
        } finally {
            outputStream = null
            socket = null
        }
    }

    fun desconectarSeguro() {
        reconexionHabilitada = false
        jobLectura?.cancel()
        jobSupervision?.cancel()
        cerrarRecursosSocket()
        activarContingenciaFailSafe("Desconexion controlada")
    }
}