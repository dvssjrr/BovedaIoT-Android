package com.example.bodega

import android.content.Context
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import java.security.MessageDigest

data class StoredCredential(
    val id: String,
    val service: String,
    val username: String,
    val secret: String
)

class VaultSecurity(context: Context) {

    private val masterKey = MasterKey.Builder(context)
        .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
        .build()

    private val prefs = EncryptedSharedPreferences.create(
        context,
        "bodega_vault_prefs",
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
    }

    fun verifyMasterKey(input: String): Boolean {
        if (input.isBlank()) return false
        val candidate = hash(input.trim()).toByteArray()
        val stored = (prefs.getString(KEY_HASH, "") ?: "").toByteArray()
        return MessageDigest.isEqual(candidate, stored)
    }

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

    fun saveAuditNote(note: String) {
        prefs.edit().putString(KEY_LAST_NOTE, note).apply()
    }

    fun getAuditNote(): String {
        return prefs.getString(KEY_LAST_NOTE, "Sin nota cifrada guardada") ?: ""
    }

    private fun hash(value: String): String {
        val bytes = MessageDigest.getInstance("SHA-256").digest(value.toByteArray(Charsets.UTF_8))
        return bytes.joinToString("") { "%02x".format(it) }
    }

    companion object {
        private const val KEY_HASH = "master_key_sha256"
        private const val KEY_LAST_NOTE = "last_encrypted_note"
        private const val KEY_CREDENTIALS = "encrypted_credentials_list"
    }
}