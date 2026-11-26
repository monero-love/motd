package io.github.trevarj.motd.data.prefs

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.AtomicFile
import java.io.File
import java.io.FileNotFoundException
import java.security.KeyStore
import java.security.MessageDigest
import java.util.Base64
import java.util.concurrent.ConcurrentHashMap
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

internal class ChatEncryptionKeys(
    context: Context,
) {
    private val directory = File(context.noBackupFilesDir, "secure-chat")

    fun isConfigured(
        networkId: Long,
        target: String,
    ): Boolean = synchronized(lock) { record(networkId, target).first.baseFile.exists() }

    fun read(
        networkId: Long,
        target: String,
    ): ByteArray? = readRecord(networkId, target)?.also { require(it.size == 32) }

    fun isAgeEnabled(
        networkId: Long,
        target: String,
    ): Boolean = isConfigured(networkId, "$AGE_TARGET$target")

    fun ageGeneration(networkId: Long): Long = ageGenerations[networkId] ?: 0L

    fun setAgeEnabled(
        networkId: Long,
        target: String,
        enabled: Boolean,
    ) = synchronized(lock) {
        if (enabled) {
            saveRecord(networkId, "$AGE_TARGET$target", byteArrayOf(1))
        } else {
            remove(networkId, "$AGE_TARGET$target")
        }
        ageGenerations[networkId] = ageGeneration(networkId) + 1
    }

    fun readAgeIdentity(networkId: Long): ByteArray? = readRecord(networkId, AGE_IDENTITY)

    fun saveAgeIdentity(
        networkId: Long,
        data: ByteArray,
    ) = saveRecord(networkId, AGE_IDENTITY, data)

    fun readAgePins(networkId: Long): ByteArray? = readRecord(networkId, AGE_PINS)

    fun saveAgePins(
        networkId: Long,
        data: ByteArray,
    ) = saveRecord(networkId, AGE_PINS, data)

    private fun readRecord(
        networkId: Long,
        target: String,
    ): ByteArray? =
        synchronized(lock) {
            val (file, binding) = record(networkId, target)
            val data =
                try {
                    file.openRead().use { it.readBytes() }
                } catch (error: FileNotFoundException) {
                    if (file.baseFile.exists()) throw error
                    return null
                }
            require(data.size in 28..MAX_RECORD_BYTES)
            Cipher.getInstance(TRANSFORMATION).run {
                init(Cipher.DECRYPT_MODE, wrappingKey(create = false), GCMParameterSpec(128, data.copyOfRange(0, 12)))
                updateAAD(binding)
                doFinal(data, 12, data.size - 12)
            }
        }

    fun save(
        networkId: Long,
        target: String,
        key: ByteArray,
    ) {
        require(key.size == 32)
        saveRecord(networkId, target, key)
    }

    private fun saveRecord(
        networkId: Long,
        target: String,
        key: ByteArray,
    ) = synchronized(lock) {
        require(key.size <= MAX_RECORD_BYTES - 28)
        val (file, binding) = record(networkId, target)
        check(directory.isDirectory || directory.mkdirs())
        val data =
            Cipher.getInstance(TRANSFORMATION).run {
                init(Cipher.ENCRYPT_MODE, wrappingKey(create = true))
                check(iv.size == 12)
                updateAAD(binding)
                iv + doFinal(key)
            }
        val output = file.startWrite()
        try {
            output.write(data)
            file.finishWrite(output)
        } catch (error: Exception) {
            file.failWrite(output)
            throw error
        }
    }

    fun remove(
        networkId: Long,
        target: String,
    ) = synchronized(lock) {
        val (file, _) = record(networkId, target)
        file.delete()
        check(!file.baseFile.exists())
    }

    private fun record(
        networkId: Long,
        target: String,
    ): Pair<AtomicFile, ByteArray> {
        val binding = "$networkId\u0000$target".encodeToByteArray()
        val digest = MessageDigest.getInstance("SHA-256").digest(binding)
        val name = Base64.getUrlEncoder().withoutPadding().encodeToString(digest)
        return AtomicFile(File(directory, name)) to binding
    }

    private fun wrappingKey(create: Boolean): SecretKey {
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (store.getKey(ALIAS, null) as? SecretKey)?.let { return it }
        check(create)
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").run {
            init(
                KeyGenParameterSpec
                    .Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setKeySize(256)
                    .build(),
            )
            generateKey()
        }
    }

    private companion object {
        val lock = Any()
        val ageGenerations = ConcurrentHashMap<Long, Long>()
        const val ALIAS = "motd-secure-chat-v1"
        const val TRANSFORMATION = "AES/GCM/NoPadding"
        const val AGE_TARGET = "\u0000AGE:"
        const val AGE_IDENTITY = "\u0000AGE identity"
        const val AGE_PINS = "\u0000AGE pins"
        const val MAX_RECORD_BYTES = 1_048_576
    }
}
