package io.github.trevarj.motd.irc.crypto.age

import io.github.trevarj.motd.irc.proto.IrcIdentityRules
import io.github.trevarj.motd.irc.proto.IrcMessage

/** App-owned persistence; private seeds and pins must be encrypted by the caller. */
data class AgeChatConfiguration(
    val enabled: (String) -> Boolean,
    val generation: () -> Long,
    val readIdentity: () -> ByteArray?,
    val saveIdentity: (ByteArray) -> Unit,
    val readPins: () -> ByteArray?,
    val savePins: (ByteArray) -> Unit,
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
    private val active = mutableSetOf<String>()
    private var delivered: Pair<String, String>? = null
    private var nick = ""
    private var bridge: AgeScriptBridge? = null
    private var generation = config.generation()

    fun reset() {
        frames.clear()
        echoes.clear()
        active.clear()
        delivered = null
        bridge = null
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
        refreshConfiguration()
        if (!isEnabled(target, rules)) return emptyList()
        nick = self
        connect(conversation(target, rules), rules)
        return takeFrames()
    }

    fun outgoing(
        message: IrcMessage,
        self: String,
        rules: IrcIdentityRules,
    ): Outgoing? {
        if (message.command.uppercase() !in setOf("PRIVMSG", "NOTICE") || message.params.size != 2) return null
        refreshConfiguration()
        val (rawTarget, text) = message.params
        val base = target(rawTarget, rules)
        if (',' in base) {
            return Outgoing(emptyList(), false).takeIf {
                base.split(',').any { name -> isEnabled(target(name, rules), rules) }
            }
        }
        if (!isEnabled(base, rules)) return null
        if (message.command.uppercase() != "PRIVMSG" || rawTarget != base || text.isEmpty() ||
            text.any { it == '\r' || it == '\n' || it == '\u0000' } || text.encodeToByteArray().size > 180
        ) {
            return Outgoing(emptyList(), false)
        }

        nick = self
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
        refreshConfiguration()
        nick = self
        if ("batch" in message.tags) return Incoming(emptyList(), message)
        val sender = message.source?.nick ?: return Incoming(emptyList(), message)
        val rawTarget = message.params.firstOrNull().orEmpty()
        val target = target(rawTarget, rules)
        val fromSelf = rules.normalize(sender) == rules.normalize(self)
        val wire = message.params.getOrNull(1)
        if (message.command == "PRIVMSG" && wire != null && wire.startsWith("AGE ")) {
            val peer = conversation(if (rules.isChannel(target) || fromSelf) target else sender, rules)
            if (!isEnabled(peer, rules)) return Incoming(emptyList(), message)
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
        when (message.command) {
            "JOIN" -> {
                if (rules.isChannel(target) && isEnabled(target, rules)) {
                    if (fromSelf) connect(target, rules) else existing?.onMemberJoined(target, sender)
                }
            }

            "PART" -> {
                if (isEnabled(target, rules)) memberLeft(existing, target, sender, self, rules)
            }

            "KICK" -> {
                if (isEnabled(target, rules) && wire != null) memberLeft(existing, target, wire, self, rules)
            }

            "QUIT" -> {
                if (existing != null) active.filter(rules::isChannel).forEach { existing.onMemberLeft(it, sender) }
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
        val session = bridge ?: createBridge().also { bridge = it }
        if (active.add(target)) {
            if (rules.isChannel(target)) session.enableChat(target) else session.enablePm(target)
        }
        return session
    }

    private fun createBridge(): AgeScriptBridge {
        val identity =
            config.readIdentity()?.let(AgeIdentity::deserialize)
                ?: AgeIdentity.generate(primitives).also { config.saveIdentity(it.serialize()) }
        return AgeScriptBridge(
            p = primitives,
            me = identity,
            store = AgeStore(primitives, config.readPins, config.savePins),
            sendPrivmsg = { target, line -> frames += IrcMessage(command = "PRIVMSG", params = listOf(target, line)) },
            raiseSignal = { _, _, _ -> },
            myNick = { nick },
            deliverChat = { _, sender, text -> delivered = sender to text },
        )
    }

    private fun takeFrames(): List<IrcMessage> = frames.toList().also { frames.clear() }

    private fun conversation(
        target: String,
        rules: IrcIdentityRules,
    ): String = if (rules.isChannel(target)) target else rules.normalize(target)

    private fun memberLeft(
        session: AgeScriptBridge?,
        channel: String,
        member: String,
        self: String,
        rules: IrcIdentityRules,
    ) {
        if (rules.normalize(member) == rules.normalize(self)) {
            active.remove(channel)
            session?.closeGame(channel)
        } else {
            session?.onMemberLeft(channel, member)
        }
    }

    private fun refreshConfiguration() {
        val current = config.generation()
        if (generation != current) {
            reset()
            generation = current
        }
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
