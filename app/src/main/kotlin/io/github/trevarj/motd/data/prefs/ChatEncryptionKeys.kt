package io.github.trevarj.motd.data.prefs

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.AtomicFile
import io.github.trevarj.motd.irc.crypto.age.AgeChannel
import io.github.trevarj.motd.irc.crypto.age.acceptsAgeGroupKeyVersion
import java.io.File
import java.io.FileNotFoundException
import java.nio.ByteBuffer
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

    fun selection(
        networkId: Long,
        target: String,
    ): SecureChatSelection =
        synchronized(lock) {
            SecureChatSelection.decode(readRecord(networkId, target)) {
                record(networkId, "$AGE_TARGET$target").first.baseFile.exists()
            }
        }

    fun readForReceive(
        networkId: Long,
        target: String,
    ): ByteArray? = selection(networkId, target).agmKey

    fun readForSend(
        networkId: Long,
        target: String,
    ): ByteArray? {
        val selected = selection(networkId, target)
        return when (selected.mode) {
            SecureChatMode.AGM -> checkNotNull(selected.agmKey)

            // AGE should already have handled this send. A concurrent mode change must not send plaintext.
            SecureChatMode.AGE -> error("AGE selected")

            SecureChatMode.OFF -> null
        }
    }

    fun ageGeneration(
        networkId: Long,
        target: String,
    ): Long = ageGenerations[networkId to target] ?: 0L

    fun saveAgm(
        networkId: Long,
        target: String,
        key: ByteArray,
    ) = synchronized(lock) {
        saveSelection(networkId, target, SecureChatSelection(SecureChatMode.AGM, key))
    }

    fun selectMode(
        networkId: Long,
        target: String,
        mode: SecureChatMode,
    ) = synchronized(lock) {
        val current = selection(networkId, target)
        if (current.mode != mode) saveSelection(networkId, target, current.copy(mode = mode))
    }

    fun forgetAgm(
        networkId: Long,
        target: String,
    ) = synchronized(lock) {
        val current = selection(networkId, target)
        val mode = if (current.mode == SecureChatMode.AGM) SecureChatMode.OFF else current.mode
        saveSelection(networkId, target, SecureChatSelection(mode, null))
    }

    private fun saveSelection(
        networkId: Long,
        target: String,
        selected: SecureChatSelection,
    ) {
        val priorMode = runCatching { selection(networkId, target).mode }.getOrNull()
        saveRecord(networkId, target, selected.encode())
        if (priorMode != selected.mode && (priorMode == SecureChatMode.AGE || selected.mode == SecureChatMode.AGE)) {
            ageGenerations[networkId to target] = ageGeneration(networkId, target) + 1
        }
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

    fun initializeAgeSequence(
        networkId: Long,
        newIdentity: Boolean,
    ): Boolean =
        synchronized(lock) {
            val existing = readRecord(networkId, AGE_SEQUENCE)
            if (existing != null) {
                require(existing.size == 5)
                return@synchronized existing[0] == 1.toByte()
            }
            val record = ByteBuffer.allocate(5).put(if (newIdentity) 1.toByte() else 0.toByte()).putInt(0)
            saveRecord(networkId, AGE_SEQUENCE, record.array())
            newIdentity
        }

    fun claimAgeSequence(networkId: Long): Int =
        synchronized(lock) {
            val data = checkNotNull(readRecord(networkId, AGE_SEQUENCE))
            require(data.size == 5)
            val record = ByteBuffer.wrap(data)
            val stored = record.getInt(1)
            require(stored >= 0)
            val next = maxOf(stored, AgeChannel.initialSendSeq(System.currentTimeMillis()))
            check(next < Int.MAX_VALUE)
            record.putInt(1, next + 1)
            saveRecord(networkId, AGE_SEQUENCE, data)
            next
        }

    fun ageGroupKeyTime(
        networkId: Long,
        channel: String,
    ): Long = readRecord(networkId, "$AGE_GROUP_KEY$channel")?.let { ByteBuffer.wrap(it).long } ?: 0L

    fun acceptAgeGroupKey(
        networkId: Long,
        channel: String,
        issuedAt: Long,
        digest: ByteArray,
    ): Boolean =
        synchronized(lock) {
            require(digest.size == 32)
            val target = "$AGE_GROUP_KEY$channel"
            val record = readRecord(networkId, target)
            if (record != null) {
                require(record.size == 40)
                val previous = ByteBuffer.wrap(record).long
                if (!acceptsAgeGroupKeyVersion(previous, record.copyOfRange(8, 40), issuedAt, digest)) return@synchronized false
                if (issuedAt == previous) return@synchronized true
            }
            saveRecord(
                networkId,
                target,
                ByteBuffer
                    .allocate(40)
                    .putLong(issuedAt)
                    .put(digest)
                    .array(),
            )
            true
        }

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
        val ageGenerations = ConcurrentHashMap<Pair<Long, String>, Long>()
        const val ALIAS = "motd-secure-chat-v1"
        const val TRANSFORMATION = "AES/GCM/NoPadding"
        const val AGE_TARGET = "\u0000AGE:"
        const val AGE_IDENTITY = "\u0000AGE identity"
        const val AGE_PINS = "\u0000AGE pins"
        const val AGE_SEQUENCE = "\u0000AGE sequence"
        const val AGE_GROUP_KEY = "\u0000AGE group key:"
        const val MAX_RECORD_BYTES = 1_048_576
    }
}
