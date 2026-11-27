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
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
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
        Text("Bóveda de Credenciales IoT", style = MaterialTheme.typography.headlineSmall)
        Spacer(modifier = Modifier.height(6.dp))
        Text("Acceso seguro — ISO 27400 / Keystore", style = MaterialTheme.typography.bodyMedium)
        Spacer(modifier = Modifier.height(16.dp))

        OutlinedTextField(
            value = keyInput,
            onValueChange = {
                keyInput = it
                errorText = null
            },
            label = { Text("Clave Maestra") },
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

        Spacer(modifier = Modifier.height(16.dp))
        Button(
            onClick = {
                if (security.verifyMasterKey(keyInput)) {
                    keyInput = ""
                    onSuccess()
                } else {
                    failedCount++
                    errorText = "401: Credencial inválida. Bóveda bloqueada por defecto (Fail-Safe)."
                }
            },
            modifier = Modifier.fillMaxWidth()
        ) {
            Text("Iniciar sesión")
        }
    }
}

@Composable
fun VaultDashboardScreen(
    security: VaultSecurity,
    modifier: Modifier = Modifier,
    onLockSession: () -> Unit
) {
    val context = LocalContext.current
    val scrollState = rememberScrollState()

    var activeRole by remember { mutableStateOf("Administrador (Wi-Fi/HTTPS)") }
    var monitoringActive by remember { mutableStateOf(true) }
    var sendEnabled by remember { mutableStateOf(true) }
    var channelFilter by remember { mutableStateOf("Todos") }
    var selectedAction by remember { mutableStateOf("Validar acceso") }
    var commandInput by remember { mutableStateOf("VALIDAR_OK") }
    var windowSeconds by remember { mutableFloatStateOf(15f) }
    var vaultStatus by remember { mutableStateOf("BLOQUEADA EN REPOSO (Fail-Safe)") }
    var failedAttempts by remember { mutableIntStateOf(0) }

    var serviceInput by remember { mutableStateOf("") }
    var userInput by remember { mutableStateOf("") }
    var secretInput by remember { mutableStateOf("") }
    var credentials by remember { mutableStateOf(security.getCredentials()) }

    var logs by remember {
        mutableStateOf(
            listOf(LogEntry(nowTime(), "Wi-Fi", "Sesión iniciada. Estado seguro por defecto."))
        )
    }

    val permissionLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions()
    ) { result ->
        val denied = result.filterValues { !it }.keys
        val msg = if (denied.isEmpty()) {
            "Permisos Bluetooth/red concedidos."
        } else {
            "Permisos denegados (${denied.joinToString()}). Fail-Safe activo."
        }
        logs = listOf(LogEntry(nowTime(), "Bluetooth", msg)) + logs
    }

    LaunchedEffect(Unit) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            val missing = listOf(
                Manifest.permission.BLUETOOTH_CONNECT,
                Manifest.permission.BLUETOOTH_SCAN
            ).filter {
                ContextCompat.checkSelfPermission(context, it) != PackageManager.PERMISSION_GRANTED
            }
            if (missing.isNotEmpty()) {
                permissionLauncher.launch(missing.toTypedArray())
            }
        }
    }

    val wifiConnected = hasNetwork(context)
    val btEnabled = isBluetoothOn(context)

    Column(
        modifier = modifier
            .fillMaxSize()
            .verticalScroll(scrollState)
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text("Panel Bóveda IoT", style = MaterialTheme.typography.titleLarge)
            OutlinedButton(onClick = onLockSession) {
                Text("Bloquear")
            }
        }

        Card(modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text("Rol y Canal Operativo", style = MaterialTheme.typography.titleMedium)
                listOf("Administrador (Wi-Fi/HTTPS)", "Usuario (BT Proximidad)").forEach { role ->
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        RadioButton(
                            selected = activeRole == role,
                            onClick = {
                                activeRole = role
                                selectedAction = if (role.startsWith("Administrador")) {
                                    "Consultar estado"
                                } else {
                                    "Validar acceso"
                                }
                            }
                        )
                        Text(role)
                    }
                }
                Text("Auditoría cifrada: ${security.getAuditNote()}", style = MaterialTheme.typography.bodySmall)
            }
        }

        Card(modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text("Monitoreo", style = MaterialTheme.typography.titleMedium)
                Text("Estado: $vaultStatus")
                Text("Canales -> Wi-Fi/Red: ${if (wifiConnected) "Activo" else "Sin enlace"} | BT: ${if (btEnabled) "Activo" else "Apagado"}")
                Text("Intentos fallidos / 401: $failedAttempts")

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text("Monitoreo continuo")
                    Switch(checked = monitoringActive, onCheckedChange = { monitoringActive = it })
                }

                Text("Filtrar canal:", style = MaterialTheme.typography.labelMedium)
                Row(verticalAlignment = Alignment.CenterVertically) {
                    listOf("Todos", "Wi-Fi", "Bluetooth").forEach { filter ->
                        RadioButton(
                            selected = channelFilter == filter,
                            onClick = { channelFilter = filter }
                        )
                        Text(filter, modifier = Modifier.padding(end = 8.dp))
                    }
                }

                val visibleLogs = if (channelFilter == "Todos") logs else logs.filter { it.channel == channelFilter }
                Text("Registro de eventos:", style = MaterialTheme.typography.labelMedium)
                visibleLogs.take(6).forEach { entry ->
                    Text("[${entry.time}][${entry.channel}] ${entry.message}", style = MaterialTheme.typography.bodySmall)
                }
            }
        }

        Card(modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Activador", style = MaterialTheme.typography.titleMedium)

                OutlinedTextField(
                    value = commandInput,
                    onValueChange = { commandInput = it },
                    label = { Text("Comando / Dato (ej. VALIDAR_OK)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )

                listOf("Validar acceso", "Consultar estado", "Sincronizar").forEach { action ->
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        RadioButton(
                            selected = selectedAction == action,
                            onClick = { selectedAction = action }
                        )
                        Text(action)
                    }
                }

                Text("Ventana de tiempo: ${windowSeconds.toInt()}s")
                Slider(
                    value = windowSeconds,
                    onValueChange = { windowSeconds = it },
                    valueRange = 5f..60f
                )

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text("Habilitar envío")
                    Switch(checked = sendEnabled, onCheckedChange = { sendEnabled = it })
                }

                Button(
                    onClick = {
                        if (!sendEnabled) {
                            failedAttempts++
                            vaultStatus = "BLOQUEADA (Fail-Safe: envío desactivado)"
                            logs = listOf(LogEntry(nowTime(), "Wi-Fi", "Bloqueo por defecto: envío deshabilitado.")) + logs
                            return@Button
                        }

                        if (selectedAction == "Validar acceso") {
                            if (!btEnabled) {
                                failedAttempts++
                                vaultStatus = "BLOQUEADA (Fail-Safe: Bluetooth apagado)"
                                logs = listOf(LogEntry(nowTime(), "Bluetooth", "Fallo proximidad BT: enlace no disponible.")) + logs
                            } else if (commandInput.trim().equals("VALIDAR_OK", ignoreCase = true)) {
                                vaultStatus = "ACCESO VALIDADO EN PROXIMIDAD (BT)"
                                security.saveAuditNote("Validación BT OK (${windowSeconds.toInt()}s)")
                                if (monitoringActive) {
                                    logs = listOf(LogEntry(nowTime(), "Bluetooth", "Acceso permitido por proximidad (${windowSeconds.toInt()}s).")) + logs
                                }
                            } else {
                                failedAttempts++
                                vaultStatus = "401 / RECHAZADO — BLOQUEADA (Fail-Safe)"
                                logs = listOf(LogEntry(nowTime(), "Bluetooth", "Clave/comando inválido '${commandInput.trim()}'.")) + logs
                            }
                        } else {
                            if (!wifiConnected) {
                                failedAttempts++
                                vaultStatus = "BLOQUEADA (Fail-Safe: sin Wi-Fi/TLS)"
                                logs = listOf(LogEntry(nowTime(), "Wi-Fi", "Error '$selectedAction': sin conectividad de red.")) + logs
                            } else {
                                vaultStatus = "OPERATIVA — $selectedAction (HTTPS/TLS)"
                                security.saveAuditNote("$selectedAction -> ${commandInput.trim()}")
                                if (monitoringActive) {
                                    logs = listOf(LogEntry(nowTime(), "Wi-Fi", "$selectedAction ejecutada (${windowSeconds.toInt()}s).")) + logs
                                }
                            }
                        }
                    },
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text("Ejecutar")
                }
            }
        }

        Card(modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Credenciales Cifradas (HU-02)", style = MaterialTheme.typography.titleMedium)

                OutlinedTextField(
                    value = serviceInput,
                    onValueChange = { serviceInput = it },
                    label = { Text("Servicio / Sistema (ej. Portal OT)") },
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
                    label = { Text("Contraseña / Clave") },
                    singleLine = true,
                    visualTransformation = PasswordVisualTransformation(),
                    modifier = Modifier.fillMaxWidth()
                )

                Button(
                    onClick = {
                        if (!wifiConnected) {
                            failedAttempts++
                            vaultStatus = "BLOQUEADA (Fail-Safe: sin Wi-Fi/TLS para gestión)"
                            logs = listOf(LogEntry(nowTime(), "Wi-Fi", "Gestión de credenciales bloqueada: sin red Wi-Fi.")) + logs
                            return@Button
                        }
                        val ok = security.saveCredential(serviceInput, userInput, secretInput)
                        if (ok) {
                            credentials = security.getCredentials()
                            vaultStatus = "CREDENCIAL CIFRADA GUARDADA (HTTPS/TLS)"
                            logs = listOf(LogEntry(nowTime(), "Wi-Fi", "Guardada credencial cifrada para '${serviceInput.trim()}'.")) + logs
                            serviceInput = ""
                            userInput = ""
                            secretInput = ""
                        } else {
                            failedAttempts++
                            vaultStatus = "401 / DATOS INCOMPLETOS — BLOQUEADA"
                            logs = listOf(LogEntry(nowTime(), "Wi-Fi", "Intento de guardar credencial incompleta.")) + logs
                        }
                    },
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text("Guardar credencial cifrada")
                }

                Text("Almacenadas (${credentials.size}):", style = MaterialTheme.typography.labelMedium)
                credentials.forEach { item ->
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text("${item.service} · ${item.username}", style = MaterialTheme.typography.bodyMedium)
                            Text("Secreto: •••••••• (Keystore/AES)", style = MaterialTheme.typography.bodySmall)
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