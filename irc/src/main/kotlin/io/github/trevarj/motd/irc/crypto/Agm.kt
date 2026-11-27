package io.github.trevarj.motd.irc.crypto

import io.github.trevarj.motd.irc.proto.IrcIdentityRules
import io.github.trevarj.motd.irc.proto.IrcMessage
import java.nio.charset.CharacterCodingException
import java.security.GeneralSecurityException
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/** HexDroid/HexChat +AGM v1. Uses the reference client's safety-number alphabet. */
object Agm {
    const val PREFIX = "+AGM "
    private const val KEY_BYTES = 32
    private const val NONCE_BYTES = 12
    private const val TAG_BYTES = 16
    private const val VERSION: Byte = 1
    private const val ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    private const val WIRE_BYTES = 400
    private val random = SecureRandom()

    fun decodeKey(text: String): ByteArray = Base64.getDecoder().decode(text.trim()).also { require(it.size == KEY_BYTES) }

    fun generateKey(): String = Base64.getEncoder().withoutPadding().encodeToString(randomBytes(KEY_BYTES))

    fun safetyNumber(key: ByteArray): String {
        require(key.size == KEY_BYTES)
        val digest = MessageDigest.getInstance("SHA-256").digest(byteArrayOf(0) + key)
        val bits = digest.take(5).fold(0L) { value, byte -> (value shl 8) or (byte.toLong() and 255L) }
        return buildString {
            for (index in 7 downTo 0) {
                append(ALPHABET[((bits shr (5 * index)) and 31L).toInt()])
                if (index == 4) append('-')
            }
        }
    }

    fun channel(name: String): String = name.lowercase()

    fun plaintextBudget(target: String): Int =
        ((WIRE_BYTES - target.encodeToByteArray().size - 10 - PREFIX.length) / 4) * 3 -
            1 - NONCE_BYTES - TAG_BYTES

    fun query(
        first: String,
        second: String,
    ): String =
        listOf(first.lowercase(), second.lowercase())
            .sortedBy { value -> value.encodeToByteArray().map { (it.toInt() and 255).toChar() }.joinToString("") }
            .joinToString("\u0000")

    fun encrypt(
        text: String,
        key: ByteArray,
        conversation: String,
    ): String {
        val nonce = randomBytes(NONCE_BYTES)
        val body = cipher(Cipher.ENCRYPT_MODE, key, nonce, conversation).doFinal(text.encodeToByteArray())
        return PREFIX + Base64.getEncoder().withoutPadding().encodeToString(byteArrayOf(VERSION) + nonce + body)
    }

    internal data class Opened(
        val text: String,
        val nonce: String,
    )

    internal fun decrypt(
        wire: String,
        key: ByteArray,
        conversation: String,
    ): Opened? {
        if (!wire.startsWith(PREFIX)) return null
        return try {
            val data = Base64.getDecoder().decode(wire.removePrefix(PREFIX))
            if (data.size < 1 + NONCE_BYTES + TAG_BYTES || data[0] != VERSION) return null
            val nonce = data.copyOfRange(1, 1 + NONCE_BYTES)
            val plain = cipher(Cipher.DECRYPT_MODE, key, nonce, conversation).doFinal(data, 1 + NONCE_BYTES, data.size - 1 - NONCE_BYTES)
            Opened(plain.decodeToString(throwOnInvalidSequence = true), Base64.getEncoder().encodeToString(nonce))
        } catch (_: IllegalArgumentException) {
            null
        } catch (_: GeneralSecurityException) {
            null
        } catch (_: CharacterCodingException) {
            null
        }
    }

    private fun randomBytes(size: Int): ByteArray = ByteArray(size).also(random::nextBytes)

    private fun cipher(
        mode: Int,
        key: ByteArray,
        nonce: ByteArray,
        conversation: String,
    ): Cipher =
        Cipher.getInstance("AES/GCM/NoPadding").apply {
            require(key.size == KEY_BYTES)
            init(mode, SecretKeySpec(key, "AES"), GCMParameterSpec(8 * TAG_BYTES, nonce))
            updateAAD(conversation.encodeToByteArray())
        }
}

/** Recognizes the wire envelope before a caller with no chat keys maps it as visible text. */
fun isEncryptedChatWireText(text: String): Boolean {
    if (text.startsWith("AGE ") && text.substring(4).substringBefore(' ') in AGE_WIRE_COMMANDS) return true
    val body =
        if (text.startsWith('\u0001') && text.endsWith('\u0001')) {
            text.dropLast(1).substringAfter(' ', "")
        } else {
            text
        }
    return body.startsWith(Agm.PREFIX)
}

private val AGE_WIRE_COMMANDS = setOf("FRAG", "MSG", "DEAL", "HELLO", "ACK", "PM", "CHAT", "IDENT", "INVITE", "REKEY")

/** An instance belongs to one IRC connection. A key read failure must stop the send. */
internal class AgmSession(
    private val sendKeyFor: ((String) -> ByteArray?)? = null,
    private val keyFor: (String) -> ByteArray?,
) {
    private val seen = LinkedHashSet<Pair<String, String>>()

    fun reset() = seen.clear()

    fun outgoing(
        message: IrcMessage,
        nick: String,
        rules: IrcIdentityRules,
        status: String,
    ): IrcMessage? {
        if (!message.isChat()) return message
        val keyFor = sendKeyFor ?: keyFor
        val target = message.params.first()
        if (',' in target) {
            return message.takeIf { target.split(',').none { keyFor(rules.normalize(channelTarget(it, rules, status))) != null } }
        }
        val peer = channelTarget(target, rules, status)
        val key = keyFor(rules.normalize(peer)) ?: return message
        val context = context(peer, nick, rules)
        val text = message.params.last()
        val encrypted =
            mapBody(text) {
                if (it.any { char -> char == '\r' || char == '\n' || char == '\u0000' || char == '\u0001' }) {
                    null
                } else {
                    Agm.encrypt(it, key, context)
                }
            } ?: return null
        val result = message.copy(params = listOf(target, encrypted))
        return result.takeIf {
            it
                .copy(tags = emptyMap())
                .serialize()
                .encodeToByteArray()
                .size <= 400
        }
    }

    fun incoming(
        message: IrcMessage,
        nick: String,
        rules: IrcIdentityRules,
        status: String,
    ): IrcMessage? {
        if (!message.isChat() || !message.params.last().contains(Agm.PREFIX)) return message
        val sender = message.source?.nick ?: return message
        val target = channelTarget(message.params.first(), rules, status)
        val peer = if (rules.isChannel(target) || rules.normalize(sender) == rules.normalize(nick)) target else sender
        val conversation = context(peer, nick, rules)
        val key =
            try {
                keyFor(rules.normalize(peer))
            } catch (_: Exception) {
                null
            } ?: return message
        var replay = false
        val clear =
            mapBody(message.params.last()) { body ->
                val opened = Agm.decrypt(body, key, conversation) ?: return@mapBody null
                if (opened.text.any { it == '\r' || it == '\n' || it == '\u0000' || it == '\u0001' }) return@mapBody null
                if ("batch" !in message.tags && !seen.add(conversation to opened.nonce)) {
                    replay = true
                    return@mapBody null
                }
                if (seen.size > 2048) seen.remove(seen.first())
                opened.text
            }
        if (replay) return null
        return clear?.let { message.copy(params = listOf(message.params.first(), it), encrypted = true) } ?: message
    }

    private fun context(
        target: String,
        nick: String,
        rules: IrcIdentityRules,
    ): String = if (rules.isChannel(target)) Agm.channel(target) else Agm.query(nick, target)

    private fun channelTarget(
        target: String,
        rules: IrcIdentityRules,
        status: String,
    ): String {
        if (rules.isChannel(target)) return target
        val stripped = target.dropWhile { it in status }
        return if (rules.isChannel(stripped)) stripped else target
    }

    private fun IrcMessage.isChat(): Boolean = (command.equals("PRIVMSG", true) || command.equals("NOTICE", true)) && params.size == 2

    private fun mapBody(
        text: String,
        transform: (String) -> String?,
    ): String? {
        if (!text.startsWith('\u0001') || !text.endsWith('\u0001')) return transform(text)
        val space = text.indexOf(' ')
        if (space < 0) return text
        if (space >= text.lastIndex) return null
        val body = transform(text.substring(space + 1, text.lastIndex)) ?: return null
        return text.take(space + 1) + body + '\u0001'
    }
}
