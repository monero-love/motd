package io.github.trevarj.motd.irc.crypto

import io.github.trevarj.motd.irc.client.FakeTransport
import io.github.trevarj.motd.irc.client.IrcClient
import io.github.trevarj.motd.irc.client.IrcClientConfig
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
            val config = IrcClientConfig("irc.example", 6697, true, "alice", "alice", "Alice")
            val client = IrcClient(config, wire.factory(), scope, agmKeyForTarget = { key.takeIf { _ -> it == "#secure" } })
            try {
                withTimeout(5_000) {
                    client.start()
                    wire.feed(":srv CAP * LS :")
                    wire.feed(":srv 001 alice :Welcome")
                    wire.feed(":srv 376 alice :End of MOTD")
                    client.state.first { it is IrcClientState.Ready }
                    assertTrue(client.sendMessage("#secure", "private channel message", null, "secure-test"))
                    val body = IrcMessage.parse(wire.sent.last()).params.last()
                    assertFalse(body.contains("private channel message"))
                    assertEquals("private channel message", Agm.decrypt(body, key, "#secure")?.text)
                    assertTrue(client.sendIfConnected(IrcMessage(command = "NOTICE", params = listOf("#secure", "private notice"))))
                    assertEquals("private notice", Agm.decrypt(IrcMessage.parse(wire.sent.last()).params.last(), key, "#secure")?.text)
                    assertTrue(client.sendMessage("#ordinary", "ordinary message", null, "ordinary-test"))
                    assertEquals("ordinary message", IrcMessage.parse(wire.sent.last()).params.last())

                    val encrypted = Agm.encrypt("message from a peer", key, "#secure")
                    wire.feed(":bob!u@h PRIVMSG #secure :$encrypted")
                    var event: IrcEvent
                    do {
                        event = client.criticalEvents.receive()
                    } while (event !is IrcEvent.ChatMessage)
                    assertEquals("message from a peer", event.text)
                }
            } finally {
                client.stop()
                scope.cancel()
            }
        }
}
