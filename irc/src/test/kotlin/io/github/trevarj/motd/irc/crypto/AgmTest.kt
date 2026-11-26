package io.github.trevarj.motd.irc.crypto

import io.github.trevarj.motd.irc.proto.IrcIdentityRules
import io.github.trevarj.motd.irc.proto.IrcMessage
import io.github.trevarj.motd.irc.proto.Prefix
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class AgmTest {
    private val key = ByteArray(32) { it.toByte() }
    private val rules = IrcIdentityRules()

    @Test
    fun readsOfficialHexChatVectors() {
        val clear = "HexChat interoperates 🔐"
        val channel = "+AGM AQABAgMEBQYHCAkKCw9nrlithLY75C/j7sOGCAjxt/NRg1uv46z3jXMWLTPxDxw8C9/ldobrQg"
        val query = "+AGM AQABAgMEBQYHCAkKCw9nrlithLY75C/j7sOGCAjxt/NRg1uv46z3/G8oTvFGldWSqYuMJROsjQ"
        assertEquals("PGQL-3Y4N", Agm.safetyNumber(key))
        assertEquals(clear, Agm.decrypt(channel, key, Agm.channel("#Secret"))?.text)
        assertEquals(clear, Agm.decrypt(query.padEnd((query.length - 5 + 3) / 4 * 4 + 5, '='), key, Agm.query("BOB", "Alice"))?.text)
        assertNull(Agm.decrypt(channel, key, "#elsewhere"))
        assertNull(Agm.decrypt(channel.dropLast(3) + "AAA", key, "#secret"))
        assertNull(Agm.decrypt(channel.replace("+AGM ", "+AGM  "), key, "#secret"))
    }

    @Test
    fun encryptsActionsAndDropsLiveReplays() {
        val bob = AgmSession { key.takeIf { _ -> it == "alice" } }
        val alice = AgmSession { key.takeIf { _ -> it == "bob" } }
        val message = IrcMessage(command = "PRIVMSG", params = listOf("Bob", "\u0001ACTION waves\u0001"))
        val sent = requireNotNull(alice.outgoing(message, "Alice", rules, ""))
        assertTrue(sent.params.last().startsWith("\u0001ACTION +AGM "))
        assertNotEquals(sent.params.last(), alice.outgoing(message, "Alice", rules, "")?.params?.last())
        val received = sent.copy(source = Prefix("Alice"))
        assertEquals(message.params, bob.incoming(received, "Bob", rules, "")?.params)
        assertNull(bob.incoming(received, "Bob", rules, ""))
        assertEquals(message.params, bob.incoming(received.copy(tags = mapOf("batch" to "history")), "Bob", rules, "")?.params)
    }

    @Test
    fun protectedMultiTargetAndOverlongSendFailClosed() {
        val session = AgmSession { key.takeIf { _ -> it == "#secure" } }
        val any = IrcMessage(command = "NOTICE", params = listOf("#secure,#other", "secret"))
        assertNull(session.outgoing(any, "alice", rules, "@"))
        val text = "x".repeat(Agm.plaintextBudget("#secure"))
        val protected = requireNotNull(session.outgoing(any.copy(params = listOf("#secure", text)), "alice", rules, "@"))
        assertFalse(protected.params.last().contains(text))
        assertNull(session.outgoing(any.copy(params = listOf("#secure", text + "x".repeat(20))), "alice", rules, "@"))
    }
}
