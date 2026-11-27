package io.github.trevarj.motd.irc.crypto.age

import io.github.trevarj.motd.irc.proto.IrcIdentityRules
import io.github.trevarj.motd.irc.proto.IrcMessage
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow

/** App-owned persistence; private seeds and pins must be encrypted by the caller. */
data class AgeChatConfiguration(
    val enabled: (String) -> Boolean,
    val generation: (String) -> Long,
    val readIdentity: () -> ByteArray?,
    val saveIdentity: (ByteArray) -> Unit,
    val readPins: () -> ByteArray?,
    val savePins: (ByteArray) -> Unit,
    val initializeSequence: (newIdentity: Boolean) -> Boolean = { true },
    val claimSequence: (() -> Int)? = null,
    val acceptGroupKey: ((channel: String, issuedAt: Long, digest: ByteArray) -> Boolean)? = null,
    val lastGroupKeyTime: (String) -> Long = { 0L },
)

data class AgeIdentityConflict(
    val target: String,
    val nick: String,
    val previousFingerprint: String,
    val newFingerprint: String,
)

/** Called by the IRC client under its wire-write lock. */
internal class AgeChatSession(
    private val config: AgeChatConfiguration,
) {
    data class Outgoing(
        val frames: List<IrcMessage>,
        val sent: Boolean,
    )

    data class Incoming(
        val frames: List<IrcMessage>,
        val event: IrcMessage?,
    )

    private val primitives = BouncyCastleAgePrimitives()
    private val frames = mutableListOf<IrcMessage>()
    private val echoes = LinkedHashMap<Pair<String, String>, String>()
    private val active = mutableMapOf<String, Long>()
    private var delivered: Pair<String, String>? = null
    private var nick = ""
    private var bridge: AgeScriptBridge? = null
    private var sequence = 0
    private val accepted = mutableMapOf<String, Pair<Long, ByteArray>>()
    private var identityTimestamp = 0L
    private var identityRules = IrcIdentityRules()
    private val _conflicts = MutableStateFlow<List<AgeIdentityConflict>>(emptyList())
    val conflicts = _conflicts.asStateFlow()

    fun reset() {
        frames.clear()
        echoes.clear()
        active.clear()
        delivered = null
        bridge = null
        _conflicts.value = emptyList()
    }

    fun isEnabled(
        target: String,
        rules: IrcIdentityRules,
    ): Boolean = config.enabled(rules.normalize(target))

    fun begin(
        target: String,
        self: String,
        rules: IrcIdentityRules,
    ): List<IrcMessage> {
        if (!isEnabled(target, rules)) return emptyList()
        nick = self
        identityRules = rules
        connect(conversation(target, rules), rules)
        return takeFrames()
    }

    fun outgoing(
        message: IrcMessage,
        self: String,
        rules: IrcIdentityRules,
    ): Outgoing? {
        if (message.command.uppercase() !in setOf("PRIVMSG", "NOTICE") || message.params.size != 2) return null
        val (rawTarget, text) = message.params
        val base = target(rawTarget, rules)
        if (',' in base) {
            return Outgoing(emptyList(), false).takeIf {
                base.split(',').any { name -> isEnabled(target(name, rules), rules) }
            }
        }
        if (!isEnabled(base, rules)) {
            forgetConversation(conversation(base, rules), rules)
            return null
        }
        if (message.command.uppercase() != "PRIVMSG" || rawTarget != base || text.isEmpty() ||
            text.any { it == '\r' || it == '\n' || it == '\u0000' } || text.encodeToByteArray().size > 180
        ) {
            return Outgoing(emptyList(), false)
        }

        nick = self
        identityRules = rules
        val target = conversation(base, rules)
        val alreadyStarted = target in active
        val session = connect(target, rules)
        if (!rules.isChannel(target) && alreadyStarted && !session.pmReady(target)) {
            session.retryPmHandshake(target)
        }
        val controls = takeFrames()
        val sent = if (rules.isChannel(target)) session.sendChat(target, text) else session.sendPm(target, text)
        val payloads = takeFrames()
        if (!sent || payloads.isEmpty()) return Outgoing(controls, false)
        val last = payloads.last()
        echoes[rules.normalize(target) to last.params.last()] = text
        if (echoes.size > 256) echoes.remove(echoes.keys.first())
        return Outgoing(controls + payloads.dropLast(1) + last.copy(tags = message.tags), true)
    }

    fun incoming(
        message: IrcMessage,
        self: String,
        rules: IrcIdentityRules,
    ): Incoming {
        nick = self
        identityRules = rules
        val sender = message.source?.nick ?: return Incoming(emptyList(), message)
        val rawTarget = message.params.firstOrNull().orEmpty()
        val target = target(rawTarget, rules)
        val fromSelf = rules.normalize(sender) == rules.normalize(self)
        val wire = message.params.getOrNull(1)
        if (message.command == "PRIVMSG" && wire != null && wire.startsWith("AGE ")) {
            val peer = conversation(if (rules.isChannel(target) || fromSelf) target else sender, rules)
            if (!isEnabled(peer, rules)) {
                forgetConversation(peer, rules)
                return Incoming(emptyList(), message)
            }
            refreshConfiguration(peer, rules)
            if (fromSelf) {
                val echo = echoes.remove(rules.normalize(peer) to wire)
                return Incoming(emptyList(), echo?.let { message.copy(params = listOf(rawTarget, it), encrypted = true) })
            }
            val session = connect(peer, rules)
            delivered = null
            val consumed = session.onAgeLine(peer, sender, wire)
            val clear = delivered
            val event =
                when {
                    !consumed -> {
                        message
                    }

                    clear != null && clear.second.none { it == '\r' || it == '\n' || it == '\u0000' } -> {
                        message.copy(
                            source = message.source.copy(nick = clear.first),
                            params = listOf(rawTarget, clear.second),
                            encrypted = true,
                        )
                    }

                    else -> {
                        null
                    }
                }
            delivered = null
            return Incoming(takeFrames(), event)
        }
        val existing = bridge
        val channel = conversation(target, rules)
        when (message.command) {
            "JOIN" -> {
                if (rules.isChannel(target) && isEnabled(target, rules)) {
                    if (fromSelf) connect(channel, rules) else existing?.onMemberJoined(channel, sender)
                }
            }

            "PART" -> {
                if (isEnabled(target, rules)) memberLeft(existing, channel, sender, self, rules)
            }

            "KICK" -> {
                if (isEnabled(target, rules) && wire != null) memberLeft(existing, channel, wire, self, rules)
            }

            "QUIT" -> {
                if (existing != null) active.keys.filter(rules::isChannel).forEach { if (isEnabled(it, rules)) existing.onMemberLeft(it, sender) }
            }

            "NICK" -> {
                existing?.onNickChange(sender, target)
            }
        }
        return Incoming(takeFrames(), message)
    }

    private fun connect(
        target: String,
        rules: IrcIdentityRules,
    ): AgeScriptBridge {
        refreshConfiguration(target, rules)
        val session = bridge ?: createBridge().also { bridge = it }
        if (active.putIfAbsent(target, config.generation(target)) == null) {
            if (rules.isChannel(target)) session.enableChat(target) else session.enablePm(target)
        }
        return session
    }

    private fun createBridge(): AgeScriptBridge {
        val existingIdentity = config.readIdentity()
        val identity =
            existingIdentity?.let(AgeIdentity::deserialize)
                ?: AgeIdentity.generate(primitives).also { config.saveIdentity(it.serialize()) }
        val allowLegacyGroupSend = config.initializeSequence(existingIdentity == null)
        return AgeScriptBridge(
            p = primitives,
            me = identity,
            store = AgeStore(primitives, config.readPins, config.savePins),
            sendPrivmsg = { target, line -> frames += IrcMessage(command = "PRIVMSG", params = listOf(target, line)) },
            raiseSignal = { _, _, _ -> },
            myNick = { nick },
            deliverChat = { _, sender, text -> delivered = sender to text },
            normalizeChannel = { identityRules.normalize(it) },
            claimSequence =
                config.claimSequence ?: {
                    val next = maxOf(AgeChannel.initialSendSeq(System.currentTimeMillis()), sequence)
                    check(next < Int.MAX_VALUE)
                    sequence = next + 1
                    next
                },
            identityTimestamp = {
                maxOf(System.currentTimeMillis(), identityTimestamp + 1).also { identityTimestamp = it }
            },
            allowLegacyGroupSend = allowLegacyGroupSend,
            acceptGroupKey =
                config.acceptGroupKey ?: { channel, time, digest ->
                    val prior = accepted[channel]
                    if (prior == null || acceptsAgeGroupKeyVersion(prior.first, prior.second, time, digest)) {
                        accepted[channel] = time to digest
                        true
                    } else {
                        false
                    }
                },
            lastGroupKeyTime = { maxOf(config.lastGroupKeyTime(it), accepted[it]?.first ?: 0L) },
            onIdentConflict = { target, peer, newFingerprint, previousFingerprint ->
                val conflict = AgeIdentityConflict(target, peer, previousFingerprint, newFingerprint)
                _conflicts.value = _conflicts.value.filterNot { it.target == target && it.nick.equals(peer, ignoreCase = true) } + conflict
            },
        )
    }

    private fun takeFrames(): List<IrcMessage> = frames.toList().also { frames.clear() }

    private fun conversation(
        target: String,
        rules: IrcIdentityRules,
    ): String = rules.normalize(target)

    private fun memberLeft(
        session: AgeScriptBridge?,
        channel: String,
        member: String,
        self: String,
        rules: IrcIdentityRules,
    ) {
        if (rules.normalize(member) == rules.normalize(self)) {
            forgetConversation(channel, rules)
        } else {
            session?.onMemberLeft(channel, member)
        }
    }

    private fun refreshConfiguration(
        target: String,
        rules: IrcIdentityRules,
    ) {
        val prior = active[target] ?: return
        if (prior != config.generation(target)) forgetConversation(target, rules)
    }

    private fun forgetConversation(
        target: String,
        rules: IrcIdentityRules,
    ) {
        if (active.remove(target) == null) return
        if (rules.isChannel(target)) bridge?.closeGame(target) else bridge?.disablePm(target)
        echoes.keys.removeAll { it.first == target }
        _conflicts.value = _conflicts.value.filterNot { it.target == target }
    }

    fun resolveIdentityConflict(
        conflict: AgeIdentityConflict,
        trust: Boolean,
        rules: IrcIdentityRules,
    ): List<IrcMessage> {
        if (conflict !in _conflicts.value || !isEnabled(conflict.target, rules)) return emptyList()
        if (bridge?.resolvePendingIdent(conflict.target, conflict.nick, conflict.newFingerprint, trust) == true) {
            _conflicts.value =
                _conflicts.value.filterNot {
                    it == conflict || (trust && it.nick.equals(conflict.nick, ignoreCase = true))
                }
        }
        return takeFrames()
    }

    private fun target(
        raw: String,
        rules: IrcIdentityRules,
    ): String {
        if (rules.isChannel(raw)) return raw
        val stripped = raw.dropWhile { it == '@' || it == '+' || it == '%' || it == '~' || it == '&' }
        return if (rules.isChannel(stripped)) stripped else raw
    }
}
