package com.example.bodega

import android.Manifest
import android.bluetooth.BluetoothManager
import android.content.Context
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.ContextCompat
import com.example.bodega.ui.theme.BodegaTheme
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

data class LogEntry(
    val time: String,
    val channel: String,
    val message: String
)

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            BodegaTheme {
                val context = LocalContext.current
                val security = remember { VaultSecurity(context) }
                var authenticated by remember { mutableStateOf(false) }

                Scaffold(modifier = Modifier.fillMaxSize()) { innerPadding ->
                    if (!authenticated) {
                        LoginScreen(
                            security = security,
                            modifier = Modifier.padding(innerPadding),
                            onSuccess = { authenticated = true }
                        )
                    } else {
                        VaultDashboardScreen(
                            security = security,
                            modifier = Modifier.padding(innerPadding),
                            onLockSession = { authenticated = false }
                        )
                    }
                }
            }
        }
    }
}

@Composable
fun LoginScreen(
    security: VaultSecurity,
    modifier: Modifier = Modifier,
    onSuccess: () -> Unit
) {
    var keyInput by remember { mutableStateOf("") }
    var errorText by remember { mutableStateOf<String?>(null) }
    var failedCount by remember { mutableIntStateOf(0) }

    Column(
        modifier = modifier
            .fillMaxSize()
            .padding(24.dp),
        verticalArrangement = Arrangement.Center
    ) {
        Text(
            text = "Bóveda de Credenciales IoT",
            style = MaterialTheme.typography.headlineSmall,
            fontWeight = FontWeight.Bold
        )
        Spacer(modifier = Modifier.height(4.dp))
        Text(
            text = "Evaluación 4 — HMAC-SHA256 & Anti-Replay (ISO 27400)",
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.secondary
        )
        Spacer(modifier = Modifier.height(20.dp))

        OutlinedTextField(
            value = keyInput,
            onValueChange = {
                keyInput = it
                errorText = null
            },
            label = { Text("Clave Maestra de Aplicación") },
            singleLine = true,
            visualTransformation = PasswordVisualTransformation(),
            modifier = Modifier.fillMaxWidth()
        )

        if (errorText != null) {
            Spacer(modifier = Modifier.height(8.dp))
            Text(
                text = "$errorText (Intentos: $failedCount)",
                color = MaterialTheme.colorScheme.error,
                style = MaterialTheme.typography.bodySmall
            )
        }

        Spacer(modifier = Modifier.height(20.dp))
        Button(
            onClick = {
                if (security.verifyMasterKey(keyInput)) {
                    keyInput = ""
                    onSuccess()
                } else {
                    failedCount++
                    security.encolarEventoOffline("Auth", "Rechazo 401 clave maestra (intento #$failedCount)")
                    errorText = "401: Credencial inválida. Bóveda bloqueada por defecto (Fail-Safe)."
                }
            },
            modifier = Modifier.fillMaxWidth()
        ) {
            Text("Iniciar sesión")
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun VaultDashboardScreen(
    security: VaultSecurity,
    modifier: Modifier = Modifier,
    onLockSession: () -> Unit
) {
    val context = LocalContext.current
    val scrollState = rememberScrollState()
    val btManager = remember { ArduinoBluetoothManager(context, security) }

    var monitoringActive by remember { mutableStateOf(true) }
    var channelFilter by remember { mutableStateOf("Todos") }
    var customCommandInput by remember { mutableStateOf("") }

    var failedAttempts by remember { mutableIntStateOf(0) }
    var showHmacDialog by remember { mutableStateOf(false) }
    var hmacInputHex by remember { mutableStateOf(security.getHmacKeyHex()) }
    var hmacErrorMsg by remember { mutableStateOf<String?>(null) }

    var serviceInput by remember { mutableStateOf("") }
    var userInput by remember { mutableStateOf("") }
    var secretInput by remember { mutableStateOf("") }
    var credentials by remember { mutableStateOf(security.getCredentials()) }

    var logs by remember {
        mutableStateOf(
            listOf(LogEntry(nowTime(), "Wi-Fi", "Sesión Evaluación 4 iniciada. Estado seguro por defecto."))
        )
    }

    val estadoBt by btManager.estadoConexion.collectAsState()
    val estadoArduino by btManager.estadoBovedaArduino.collectAsState()
    val eventosArduino by btManager.historialEventos.collectAsState()

    fun intentarConectarHc05() {
        val hc05 = btManager.buscarDispositivoEmparejado("HC-05")
        if (hc05 != null) {
            btManager.conectar(hc05)
            logs = listOf(LogEntry(nowTime(), "Bluetooth", "Iniciando enlace serial 9600 con ${hc05.name}...")) + logs
        } else {
            failedAttempts++
            logs = listOf(LogEntry(nowTime(), "Bluetooth", "No se encontró HC-05 emparejado en ajustes de Android.")) + logs
        }
    }

    val permissionLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions()
    ) { result ->
        val denied = result.filterValues { !it }.keys
        if (denied.isEmpty()) {
            logs = listOf(LogEntry(nowTime(), "Bluetooth", "Permisos Bluetooth concedidos.")) + logs
            intentarConectarHc05()
        } else {
            failedAttempts++
            logs = listOf(LogEntry(nowTime(), "Bluetooth", "Permisos denegados (${denied.joinToString()}). Fail-Safe activo.")) + logs
        }
    }

    fun solicitarPermisosYConectar() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            val missing = listOf(
                Manifest.permission.BLUETOOTH_CONNECT,
                Manifest.permission.BLUETOOTH_SCAN
            ).filter {
                ContextCompat.checkSelfPermission(context, it) != PackageManager.PERMISSION_GRANTED
            }
            if (missing.isNotEmpty()) {
                permissionLauncher.launch(missing.toTypedArray())
            } else {
                intentarConectarHc05()
            }
        } else {
            intentarConectarHc05()
        }
    }

    LaunchedEffect(eventosArduino) {
        val ultimo = eventosArduino.firstOrNull() ?: return@LaunchedEffect
        logs = (listOf(LogEntry(nowTime(), "Bluetooth", ultimo)) + logs).take(40)
    }

    DisposableEffect(Unit) {
        onDispose {
            btManager.desconectarSeguro()
        }
    }

    val wifiConnected = hasNetwork(context)
    val btConnected = estadoBt == EstadoConexion.CONECTADO_SEGURO
    val btEnabled = isBluetoothOn(context) || btConnected

    Column(
        modifier = modifier
            .fillMaxSize()
            .verticalScroll(scrollState)
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        // ENCABEZADO
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text("Bóveda IoT — Evaluación 4", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
                Text("Firmware UNO HMAC-SHA256 & Anti-Replay", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.secondary)
            }
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                Button(onClick = { solicitarPermisosYConectar() }) {
                    Text(if (btConnected) "BT Conectado" else "Conectar BT")
                }
                OutlinedButton(onClick = {
                    btManager.desconectarSeguro()
                    onLockSession()
                }) {
                    Text("Bloquear")
                }
            }
        }

        // DIÁLOGO CONFIGURACIÓN CLAVE HMAC (32 HEX)
        if (showHmacDialog) {
            AlertDialog(
                onDismissRequest = { showHmacDialog = false },
                title = { Text("Configurar Clave HMAC (Evaluación 4)") },
                text = {
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text(
                            "La clave HMAC debe tener exactamente 32 caracteres hexadecimales (16 bytes) " +
                                    "y coincidir con la cargada en la EEPROM del Arduino (vía USB Serial).",
                            style = MaterialTheme.typography.bodySmall
                        )
                        OutlinedTextField(
                            value = hmacInputHex,
                            onValueChange = {
                                hmacInputHex = it.uppercase()
                                hmacErrorMsg = null
                            },
                            label = { Text("Clave HMAC (32 caracteres HEX)") },
                            singleLine = true,
                            textStyle = androidx.compose.ui.text.TextStyle(fontFamily = FontFamily.Monospace, fontSize = 12.sp)
                        )
                        if (hmacErrorMsg != null) {
                            Text(hmacErrorMsg!!, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
                        }
                        Text(
                            "Aprovisionamiento USB Arduino:\nKEY:<32 hex>\nPIN:<4-8 dígitos>\nFIN",
                            style = MaterialTheme.typography.bodySmall,
                            fontFamily = FontFamily.Monospace,
                            modifier = Modifier
                                .background(MaterialTheme.colorScheme.surfaceVariant, RoundedCornerShape(4.dp))
                                .padding(8.dp)
                        )
                    }
                },
                confirmButton = {
                    Button(
                        onClick = {
                            if (security.setHmacKeyHex(hmacInputHex)) {
                                showHmacDialog = false
                                logs = listOf(LogEntry(nowTime(), "Seguridad", "Clave HMAC actualizada: ${hmacInputHex.take(8)}...")) + logs
                            } else {
                                hmacErrorMsg = "Debe ser exacto 32 caracteres Hex (0-9, A-F)."
                            }
                        }
                    ) {
                        Text("Guardar")
                    }
                },
                dismissButton = {
                    TextButton(onClick = { showHmacDialog = false }) {
                        Text("Cancelar")
                    }
                }
            )
        }

        // CARD 1: ESTADO Y MONITOREO EN TIEMPO REAL
        Card(modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text("Estado del Microcontrolador", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                    IconButton(onClick = { showHmacDialog = true }) {
                        Text("🔑", fontSize = 18.sp)
                    }
                }

                Surface(
                    shape = RoundedCornerShape(8.dp),
                    color = if (btConnected) MaterialTheme.colorScheme.primaryContainer else MaterialTheme.colorScheme.errorContainer,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(modifier = Modifier.padding(10.dp)) {
                        Text(
                            text = estadoArduino,
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.Bold,
                            color = if (btConnected) MaterialTheme.colorScheme.onPrimaryContainer else MaterialTheme.colorScheme.onErrorContainer
                        )
                        Text(
                            text = "Enlace BT: ${estadoBt.name} | HMAC: ${security.getHmacKeyHex().take(8)}...",
                            style = MaterialTheme.typography.bodySmall,
                            color = if (btConnected) MaterialTheme.colorScheme.onPrimaryContainer else MaterialTheme.colorScheme.onErrorContainer
                        )
                    }
                }

                Text("Canales -> Wi-Fi: ${if (wifiConnected) "Activo (HTTPS)" else "Sin red"} | BT HC-05: ${if (btConnected) "Conectado" else if (btEnabled) "Listo" else "Apagado"}")
                Text("Eventos pendientes de sincronizar: ${security.obtenerEventosPendientes().size}")

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text("Monitoreo continuo (Latido 8s PING)")
                    Switch(
                        checked = monitoringActive,
                        onCheckedChange = {
                            monitoringActive = it
                            btManager.setMonitoreoContinuo(it)
                        }
                    )
                }
            }
        }

        // CARD 2: COMANDOS EVALUACIÓN 4 ARDUINO
        Card(modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text("Panel de Control Arduino (Evaluación 4)", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)

                Text("Comandos directos firmados con HMAC-SHA256:", style = MaterialTheme.typography.bodySmall)

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Button(
                        onClick = {
                            if (btConnected) {
                                btManager.enviarValidarAcceso()
                            } else {
                                failedAttempts++
                                logs = listOf(LogEntry(nowTime(), "Bluetooth", "Fallo al enviar VALIDAR_OK: BT no conectado.")) + logs
                            }
                        },
                        modifier = Modifier.weight(1f)
                    ) {
                        Text("🔓 Validar Acceso", fontSize = 12.sp)
                    }

                    Button(
                        onClick = {
                            if (btConnected) {
                                btManager.enviarBloquear()
                            } else {
                                failedAttempts++
                                logs = listOf(LogEntry(nowTime(), "Bluetooth", "Fallo al enviar BLOQUEAR: BT no conectado.")) + logs
                            }
                        },
                        colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error),
                        modifier = Modifier.weight(1f)
                    ) {
                        Text("🔒 Bloquear Remoto", fontSize = 12.sp)
                    }
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    OutlinedButton(
                        onClick = {
                            if (btConnected) {
                                btManager.enviarResetLocal()
                            } else {
                                failedAttempts++
                                logs = listOf(LogEntry(nowTime(), "Bluetooth", "Fallo al enviar RESET_LOCAL: BT no conectado.")) + logs
                            }
                        },
                        modifier = Modifier.weight(1f)
                    ) {
                        Text("🔄 Reset Keypad", fontSize = 12.sp)
                    }

                    OutlinedButton(
                        onClick = {
                            if (btConnected) {
                                btManager.enviarConsultarEstado()
                            } else {
                                failedAttempts++
                                logs = listOf(LogEntry(nowTime(), "Bluetooth", "Fallo al consultar estado: BT no conectado.")) + logs
                            }
                        },
                        modifier = Modifier.weight(1f)
                    ) {
                        Text("📋 Estado", fontSize = 12.sp)
                    }

                    OutlinedButton(
                        onClick = {
                            if (btConnected) {
                                btManager.enviarPing()
                            }
                        },
                        modifier = Modifier.weight(0.8f)
                    ) {
                        Text("💓 Ping", fontSize = 12.sp)
                    }
                }

                HorizontalDivider()

                Text("Enviar comando personalizado:", style = MaterialTheme.typography.labelMedium)
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    OutlinedTextField(
                        value = customCommandInput,
                        onValueChange = { customCommandInput = it.uppercase() },
                        label = { Text("Comando (ej. VALIDAR_OK)") },
                        singleLine = true,
                        modifier = Modifier.weight(1f)
                    )

                    Button(
                        onClick = {
                            val cmd = customCommandInput.trim()
                            if (cmd.isNotEmpty()) {
                                if (btConnected) {
                                    btManager.enviarComandoSeguro(cmd)
                                    customCommandInput = ""
                                } else {
                                    failedAttempts++
                                    logs = listOf(LogEntry(nowTime(), "Bluetooth", "Fallo al enviar '$cmd': BT no conectado.")) + logs
                                }
                            }
                        }
                    ) {
                        Text("Enviar")
                    }
                }
            }
        }

        // CARD 3: REGISTRO DE EVENTOS Y FILTRADO
        Card(modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text("Registro Auditoría ISO 27400", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                    TextButton(
                        onClick = {
                            btManager.sincronizarColaExternaSiHayRed()
                        }
                    ) {
                        Text("Sincronizar Red")
                    }
                }

                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("Filtrar:", style = MaterialTheme.typography.labelMedium, modifier = Modifier.padding(end = 6.dp))
                    listOf("Todos", "Wi-Fi", "Bluetooth").forEach { filter ->
                        RadioButton(
                            selected = channelFilter == filter,
                            onClick = { channelFilter = filter }
                        )
                        Text(filter, modifier = Modifier.padding(end = 8.dp), fontSize = 12.sp)
                    }
                }

                val visibleLogs = if (channelFilter == "Todos") logs else logs.filter { it.channel == channelFilter }
                Surface(
                    color = MaterialTheme.colorScheme.surfaceVariant,
                    shape = RoundedCornerShape(6.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(modifier = Modifier.padding(8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        visibleLogs.take(8).forEach { entry ->
                            Text(
                                text = "[${entry.time}][${entry.channel}] ${entry.message}",
                                style = MaterialTheme.typography.bodySmall,
                                fontFamily = FontFamily.Monospace,
                                fontSize = 11.sp
                            )
                        }
                    }
                }
            }
        }

        // CARD 4: ALMACÉN CIFRADO DE CREDENCIALES (HU-02)
        Card(modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Almacén Cifrado de Credenciales (HU-02)", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)

                OutlinedTextField(
                    value = serviceInput,
                    onValueChange = { serviceInput = it },
                    label = { Text("Servicio / Sistema") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = userInput,
                    onValueChange = { userInput = it },
                    label = { Text("Usuario") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = secretInput,
                    onValueChange = { secretInput = it },
                    label = { Text("Contraseña / Secreto") },
                    singleLine = true,
                    visualTransformation = PasswordVisualTransformation(),
                    modifier = Modifier.fillMaxWidth()
                )

                Button(
                    onClick = {
                        val ok = security.saveCredential(serviceInput, userInput, secretInput)
                        if (ok) {
                            credentials = security.getCredentials()
                            logs = listOf(LogEntry(nowTime(), "Wi-Fi", "Guardada credencial cifrada para '${serviceInput.trim()}'.")) + logs
                            serviceInput = ""
                            userInput = ""
                            secretInput = ""
                        } else {
                            failedAttempts++
                            logs = listOf(LogEntry(nowTime(), "Wi-Fi", "Intento de guardar credencial incompleta.")) + logs
                        }
                    },
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text("Guardar Credencial Cifrada")
                }

                Text("Credenciales guardadas (${credentials.size}):", style = MaterialTheme.typography.labelMedium)
                credentials.forEach { item ->
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text("${item.service} · ${item.username}", style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium)
                            Text("Secreto: •••••••• (AES-256 SIV/GCM)", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.secondary)
                        }
                        TextButton(
                            onClick = {
                                if (security.deleteCredential(item.id)) {
                                    credentials = security.getCredentials()
                                    logs = listOf(LogEntry(nowTime(), "Wi-Fi", "Eliminada credencial '${item.service}'.")) + logs
                                }
                            }
                        ) {
                            Text("Eliminar")
                        }
                    }
                }
            }
        }
    }
}

private fun hasNetwork(context: Context): Boolean {
    val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return false
    val net = cm.activeNetwork ?: return false
    val caps = cm.getNetworkCapabilities(net) ?: return false
    return caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ||
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)
}

private fun isBluetoothOn(context: Context): Boolean {
    val mgr = context.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager
    return mgr?.adapter?.isEnabled == true
}

private fun nowTime(): String {
    return SimpleDateFormat("HH:mm:ss", Locale.getDefault()).format(Date())
}
