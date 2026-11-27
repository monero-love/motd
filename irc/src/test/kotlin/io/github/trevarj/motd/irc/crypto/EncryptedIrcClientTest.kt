package io.github.trevarj.motd.irc.crypto

import io.github.trevarj.motd.irc.client.FakeTransport
import io.github.trevarj.motd.irc.client.IrcClient
import io.github.trevarj.motd.irc.client.IrcClientConfig
import io.github.trevarj.motd.irc.crypto.age.AgeChatConfiguration
import io.github.trevarj.motd.irc.event.IrcClientState
import io.github.trevarj.motd.irc.event.IrcEvent
import io.github.trevarj.motd.irc.proto.IrcMessage
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class EncryptedIrcClientTest {
    @Test
    fun chatAndRawSendsUseEncryptionAndInboundEventsCarryPlaintext(): Unit =
        runBlocking {
            val scope = CoroutineScope(coroutineContext + SupervisorJob())
            val wire = FakeTransport()
            val key = Agm.decodeKey(Agm.generateKey())
            val pmKey = Agm.decodeKey(Agm.generateKey())
            val config = IrcClientConfig("irc.example", 6697, true, "alice", "alice", "Alice")
            val keys = mapOf("#secure" to key, "bob" to pmKey)
            val client = IrcClient(config, wire.factory(), scope, agmKeyForTarget = keys::get)
            try {
                withTimeout(5_000) {
                    client.start()
                    wire.feed(":srv CAP * LS :")
                    wire.feed(":srv 001 alice :Welcome")
                    wire.feed(":srv 376 alice :End of MOTD")
                    client.state.first { it is IrcClientState.Ready }
                    var sentEncrypted: Boolean? = null
                    assertTrue(
                        client.sendMessage("#secure", "private channel message", null, "secure-test", onSent = { sentEncrypted = it }),
                    )
                    assertEquals(true, sentEncrypted)
                    val body = IrcMessage.parse(wire.sent.last()).params.last()
                    assertFalse(body.contains("private channel message"))
                    assertEquals("private channel message", Agm.decrypt(body, key, "#secure")?.text)
                    assertTrue(client.sendIfConnected(IrcMessage(command = "NOTICE", params = listOf("#secure", "private notice"))))
                    assertEquals("private notice", Agm.decrypt(IrcMessage.parse(wire.sent.last()).params.last(), key, "#secure")?.text)
                    assertTrue(
                        client.sendMessage("#ordinary", "ordinary message", null, "ordinary-test", onSent = { sentEncrypted = it }),
                    )
                    assertEquals(false, sentEncrypted)
                    assertEquals("ordinary message", IrcMessage.parse(wire.sent.last()).params.last())

                    val query = Agm.query("bob", "ALICE")
                    assertTrue(client.sendMessage("Bob", "private query message", null, "private-test"))
                    val pm = IrcMessage.parse(wire.sent.last())
                    assertEquals("Bob", pm.params.first())
                    assertFalse(pm.params.last().contains("private query message"))
                    assertEquals("private query message", Agm.decrypt(pm.params.last(), pmKey, query)?.text)

                    val encrypted = Agm.encrypt("message from a peer", key, "#secure")
                    wire.feed(":bob!u@h PRIVMSG #secure :$encrypted")
                    val channelMessage = nextChat(client)
                    assertEquals("message from a peer", channelMessage.text)
                    assertTrue(channelMessage.encrypted)

                    wire.feed("@+encrypted=1 :bob!u@h PRIVMSG #secure :ordinary channel text")
                    assertFalse(nextChat(client).encrypted)

                    wire.feed(":Bob!u@h PRIVMSG alice :${Agm.encrypt("private reply", pmKey, query)}")
                    val privateReply = nextChat(client)
                    assertEquals("private reply", privateReply.text)
                    assertEquals("Bob", privateReply.source.nick)
                    assertEquals("alice", privateReply.target)

                    wire.feed(":alice!u@h PRIVMSG Bob :${pm.params.last()}")
                    val echo = nextChat(client)
                    assertEquals("private query message", echo.text)
                    assertEquals("Bob", echo.target)
                    assertTrue(echo.isSelf)
                }
            } finally {
                client.stop()
                scope.cancel()
            }
        }

    @Test
    fun switchingFromAgeToAgmReplacesTheWireMode(): Unit =
        runBlocking {
            val scope = CoroutineScope(coroutineContext + SupervisorJob())
            val wire = FakeTransport()
            val key = Agm.decodeKey(Agm.generateKey())
            var ageSelected = true
            val client =
                IrcClient(
                    IrcClientConfig("irc.example", 6697, true, "alice", "alice", "Alice"),
                    wire.factory(),
                    scope,
                    agmKeyForTarget = { key.takeIf { _ -> it == "#secure" } },
                    ageConfiguration =
                        AgeChatConfiguration(
                            enabled = { ageSelected && it == "#secure" },
                            generation = { if (ageSelected) 0L else 1L },
                            readIdentity = { null },
                            saveIdentity = {},
                            readPins = { null },
                            savePins = {},
                        ),
                    agmSendKeyForTarget = {
                        if (ageSelected && it == "#secure") error("AGE selected")
                        key.takeIf { _ -> it == "#secure" }
                    },
                )
            try {
                withTimeout(5_000) {
                    client.start()
                    wire.feed(":srv CAP * LS :")
                    wire.feed(":srv 001 alice :Welcome")
                    wire.feed(":srv 376 alice :End of MOTD")
                    client.state.first { it is IrcClientState.Ready }
                    var sentEncrypted: Boolean? = null
                    assertTrue(client.sendMessage("#secure", "AGE message", null, "age-test", onSent = { sentEncrypted = it }))
                    assertEquals(true, sentEncrypted)
                    assertTrue(
                        IrcMessage
                            .parse(wire.sent.last())
                            .params
                            .last()
                            .startsWith("AGE "),
                    )
                    val beforeSwitch = wire.sent.size
                    ageSelected = false
                    assertTrue(client.sendMessage("#secure", "AGM message", null, "agm-test"))
                    val newFrames = wire.sent.drop(beforeSwitch).map(IrcMessage::parse)
                    assertEquals(1, newFrames.size)
                    assertEquals("AGM message", Agm.decrypt(newFrames.single().params.last(), key, "#secure")?.text)
                }
            } finally {
                client.stop()
                scope.cancel()
            }
        }

    @Test
    fun decryptsAnAgeEchoInsideALiveLabeledResponse(): Unit =
        runBlocking {
            val scope = CoroutineScope(coroutineContext + SupervisorJob())
            val wire = FakeTransport()
            val client =
                IrcClient(
                    IrcClientConfig("irc.example", 6697, true, "alice", "alice", "Alice"),
                    wire.factory(),
                    scope,
                    ageConfiguration =
                        AgeChatConfiguration(
                            enabled = { it == "#secure" },
                            generation = { 0 },
                            readIdentity = { null },
                            saveIdentity = {},
                            readPins = { null },
                            savePins = {},
                        ),
                )
            try {
                withTimeout(5_000) {
                    client.start()
                    val caps = "message-tags batch labeled-response echo-message"
                    wire.feed(":srv CAP * LS :$caps")
                    wire.feed(":srv CAP alice ACK :$caps")
                    wire.feed(":srv 001 alice :Welcome")
                    client.state.first { it is IrcClientState.Ready }

                    assertTrue(client.sendMessage("#secure", "AGE echo", null, "secure-label"))
                    val encrypted = IrcMessage.parse(wire.sent.last()).params.last()
                    wire.feed("@label=secure-label :srv BATCH +secure labeled-response")
                    wire.feed("@batch=secure :alice!u@h PRIVMSG #secure :$encrypted")
                    wire.feed(":srv BATCH -secure")
                    val echo = nextChat(client)
                    assertEquals("AGE echo", echo.text)
                    assertTrue(echo.encrypted)
                    assertTrue(echo.isSelf)
                    assertEquals("secure-label", echo.ctx.label)
                }
            } finally {
                client.stop()
                scope.cancel()
            }
        }

    private suspend fun nextChat(client: IrcClient): IrcEvent.ChatMessage {
        while (true) {
            val event = client.criticalEvents.receive()
            if (event is IrcEvent.ChatMessage) return event
        }
    }
}
