package com.example.bodega

import android.content.Context
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import org.json.JSONArray
import org.json.JSONObject
import java.security.MessageDigest
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

data class StoredCredential(
    val id: String,
    val service: String,
    val username: String,
    val secret: String
)

/**
 * Gestor de Seguridad y Cifrado para Evaluación 4 - Bóveda IoT
 * Implementa:
 * - Almacenamiento seguro Keystore/AES-256 (EncryptedSharedPreferences)
 * - HMAC-SHA256 (truncado a 16 bytes / 32 caracteres hexadecimales) para comunicación Arduino UNO (Evaluación 4)
 * - Contador de secuencia monótono anti-replay
 * - Almacenamiento local de clave HMAC del dispositivo (16 bytes = 32 hex)
 * - Gestión de credenciales cifradas (ISO 27400)
 */
class VaultSecurity(context: Context) {

    private val masterKey = MasterKey.Builder(context)
        .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
        .build()

    private val prefs = EncryptedSharedPreferences.create(
        context,
        "boveda_eva4_vault_prefs",
        masterKey,
        EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
        EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
    )

    init {
        if (!prefs.contains(KEY_HASH)) {
            prefs.edit().putString(KEY_HASH, hash("Boveda2026!")).apply()
        }
        if (!prefs.contains(KEY_CREDENTIALS)) {
            prefs.edit().putString(KEY_CREDENTIALS, "").apply()
        }
        if (!prefs.contains(KEY_OFFLINE_QUEUE)) {
            prefs.edit().putString(KEY_OFFLINE_QUEUE, "[]").apply()
        }
        if (!prefs.contains(KEY_HMAC_SECRET)) {
            // Clave HMAC por defecto: 16 bytes en hexadecimal (32 caracteres)
            prefs.edit().putString(KEY_HMAC_SECRET, DEFAULT_HMAC_HEX).apply()
        }
        if (!prefs.contains(KEY_SEQ_COUNTER)) {
            prefs.edit().putLong(KEY_SEQ_COUNTER, 100L).apply()
        }
    }

    // --- AUTENTICACION Y LOGICA MAESTRA ---

    fun verifyMasterKey(input: String): Boolean {
        if (input.isBlank()) return false
        val candidate = hash(input.trim()).toByteArray()
        val stored = (prefs.getString(KEY_HASH, "") ?: "").toByteArray()
        return MessageDigest.isEqual(candidate, stored)
    }

    private fun hash(value: String): String {
        val bytes = MessageDigest.getInstance("SHA-256").digest(value.toByteArray(Charsets.UTF_8))
        return bytes.joinToString("") { "%02x".format(it) }
    }

    // --- CLAVE HMAC DEL DISPOSITIVO (EVALUACIÓN 4) ---

    fun getHmacKeyHex(): String {
        return prefs.getString(KEY_HMAC_SECRET, DEFAULT_HMAC_HEX) ?: DEFAULT_HMAC_HEX
    }

    fun setHmacKeyHex(hexKey: String): Boolean {
        val clean = hexKey.trim().uppercase()
        if (clean.length != 32 || !clean.matches(Regex("[0-9A-F]{32}"))) {
            return false
        }
        prefs.edit().putString(KEY_HMAC_SECRET, clean).apply()
        saveAuditNote("Clave HMAC de dispositivo actualizada (32 hex)")
        return true
    }

    fun getHmacKeyBytes(): ByteArray {
        val hex = getHmacKeyHex()
        val bytes = ByteArray(16)
        for (i in 0 until 16) {
            val firstDigit = Character.digit(hex[2 * i], 16)
            val secondDigit = Character.digit(hex[2 * i + 1], 16)
            bytes[i] = ((firstDigit shl 4) + secondDigit).toByte()
        }
        return bytes
    }

    // --- SECUENCIA MONÓTONA (ANTI-REPLAY EVALUACIÓN 4) ---

    @Synchronized
    fun getNextSequence(): Long {
        val current = prefs.getLong(KEY_SEQ_COUNTER, 100L)
        val next = current + 1
        prefs.edit().putLong(KEY_SEQ_COUNTER, next).apply()
        return next
    }

    // --- CRIPTOGRAFÍA DE TRAMAS ARDUINO (HMAC-SHA256 - EVALUACIÓN 4) ---

    /**
     * Calcula la firma HMAC-SHA256 del texto [datos] utilizando la clave HMAC de 16 bytes.
     * Retorna los primeros 16 bytes como 32 caracteres hexadecimales en mayúscula.
     */
    fun calcularFirmaTrama(datos: String): String {
        val mac = Mac.getInstance("HmacSHA256")
        val secretKey = SecretKeySpec(getHmacKeyBytes(), "HmacSHA256")
        mac.init(secretKey)
        val hmacFull = mac.doFinal(datos.toByteArray(Charsets.UTF_8))
        val hmacTruncated = hmacFull.copyOf(16)
        return hmacTruncated.joinToString("") { "%02X".format(it) }
    }

    /**
     * Construye un paquete seguro para enviar al Arduino UNO (Evaluación 4).
     * Formato: <TIPO|SEQ|ACCION|FIRMA_HMAC_32HEX>
     */
    fun construirPaqueteSeguro(tipo: String, seq: Long, payload: String): String {
        val cuerpo = "$tipo|$seq|$payload"
        val firma = calcularFirmaTrama(cuerpo)
        return "<$cuerpo|$firma>\n"
    }

    /**
     * Valida y descompone un paquete recibido desde el Arduino.
     * Formato esperado: <TIPO|SEQ|PAYLOAD|FIRMA_HMAC_32HEX>
     * Retorna Triple(Tipo, Seq, Payload) o null si la firma o el formato es inválido.
     */
    fun validarYParsearPaquete(paqueteCrudo: String): Triple<String, String, String>? {
        val limpio = paqueteCrudo.trim()
        if (!limpio.startsWith("<") || !limpio.endsWith(">")) return null
        val contenido = limpio.substring(1, limpio.length - 1)
        val partes = contenido.split("|")
        if (partes.size != 4) return null

        val tipo = partes[0]
        val seqStr = partes[1]
        val payload = partes[2]
        val firmaRecibida = partes[3]

        val cuerpo = "$tipo|$seqStr|$payload"
        val firmaEsperada = calcularFirmaTrama(cuerpo)

        if (!firmaRecibida.equals(firmaEsperada, ignoreCase = true)) {
            return null
        }

        return Triple(tipo, seqStr, payload)
    }

    // --- GESTIÓN DE CREDENCIALES (HU-02 / ISO 27400) ---

    fun saveCredential(service: String, username: String, secret: String): Boolean {
        val cleanService = service.trim()
        val cleanUser = username.trim()
        val cleanSecret = secret.trim()
        if (cleanService.isEmpty() || cleanUser.isEmpty() || cleanSecret.isEmpty()) return false

        val current = getCredentials().toMutableList()
        val id = "${System.currentTimeMillis()}_${cleanService.hashCode()}"
        current.add(0, StoredCredential(id, cleanService, cleanUser, cleanSecret))
        persistCredentials(current)
        saveAuditNote("Credencial cifrada guardada: $cleanService ($cleanUser)")
        return true
    }

    fun getCredentials(): List<StoredCredential> {
        val raw = prefs.getString(KEY_CREDENTIALS, "") ?: ""
        if (raw.isBlank()) return emptyList()
        return raw.split("||").mapNotNull { entry ->
            val parts = entry.split("::")
            if (parts.size == 4) {
                StoredCredential(
                    id = decode(parts[0]),
                    service = decode(parts[1]),
                    username = decode(parts[2]),
                    secret = decode(parts[3])
                )
            } else null
        }
    }

    fun deleteCredential(id: String): Boolean {
        val current = getCredentials()
        val updated = current.filterNot { it.id == id }
        if (updated.size == current.size) return false
        persistCredentials(updated)
        saveAuditNote("Credencial eliminada del almacén cifrado")
        return true
    }

    private fun persistCredentials(list: List<StoredCredential>) {
        val encoded = list.joinToString("||") { item ->
            listOf(
                encode(item.id),
                encode(item.service),
                encode(item.username),
                encode(item.secret)
            ).joinToString("::")
        }
        prefs.edit().putString(KEY_CREDENTIALS, encoded).apply()
    }

    private fun encode(text: String): String =
        java.util.Base64.getEncoder().encodeToString(text.toByteArray(Charsets.UTF_8))

    private fun decode(text: String): String =
        String(java.util.Base64.getDecoder().decode(text), Charsets.UTF_8)

    // --- AUDITORÍA Y COLA OFFLINE ---

    fun saveAuditNote(note: String) {
        prefs.edit().putString(KEY_LAST_NOTE, note).apply()
    }

    fun getAuditNote(): String {
        return prefs.getString(KEY_LAST_NOTE, "Sin nota cifrada guardada") ?: ""
    }

    fun encolarEventoOffline(canal: String, evento: String) {
        val actual = JSONArray(prefs.getString(KEY_OFFLINE_QUEUE, "[]"))
        val item = JSONObject().apply {
            put("timestamp", System.currentTimeMillis())
            put("canal", canal)
            put("evento", evento)
        }
        actual.put(item)
        prefs.edit().putString(KEY_OFFLINE_QUEUE, actual.toString()).apply()
        saveAuditNote("[$canal] $evento")
    }

    fun obtenerEventosPendientes(): List<JSONObject> {
        val arr = JSONArray(prefs.getString(KEY_OFFLINE_QUEUE, "[]"))
        val lista = mutableListOf<JSONObject>()
        for (i in 0 until arr.length()) {
            lista.add(arr.getJSONObject(i))
        }
        return lista
    }

    fun limpiarColaOffline() {
        prefs.edit().putString(KEY_OFFLINE_QUEUE, "[]").apply()
    }

    companion object {
        private const val KEY_HASH = "master_key_sha256"
        private const val KEY_LAST_NOTE = "last_encrypted_note"
        private const val KEY_CREDENTIALS = "encrypted_credentials_list"
        private const val KEY_OFFLINE_QUEUE = "offline_sync_queue"
        private const val KEY_HMAC_SECRET = "hmac_device_key_hex"
        private const val KEY_SEQ_COUNTER = "monotonic_seq_counter"

        // Clave HMAC de 16 bytes (32 hex) usada en el firmware Arduino UNO de la Evaluación 4
        const val DEFAULT_HMAC_HEX = "413034325F455641345F4B4559303031" // "A042_EVA4_KEY001" en Hex
    }
}
