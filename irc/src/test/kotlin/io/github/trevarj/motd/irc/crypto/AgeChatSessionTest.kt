package io.github.trevarj.motd.irc.crypto

import io.github.trevarj.motd.irc.crypto.age.AgeChatConfiguration
import io.github.trevarj.motd.irc.crypto.age.AgeChatSession
import io.github.trevarj.motd.irc.crypto.age.AgeIdentity
import io.github.trevarj.motd.irc.crypto.age.AgeStore
import io.github.trevarj.motd.irc.crypto.age.BouncyCastleAgePrimitives
import io.github.trevarj.motd.irc.proto.IrcIdentityRules
import io.github.trevarj.motd.irc.proto.IrcMessage
import io.github.trevarj.motd.irc.proto.Prefix
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class AgeChatSessionTest {
    private val rules = IrcIdentityRules()

    private class Peer(
        val nick: String,
        val target: String,
    ) {
        var identity: ByteArray? = null
        var pins: ByteArray? = null
        var enabled = true
        val session =
            AgeChatSession(
                AgeChatConfiguration(
                    enabled = { enabled && it == target },
                    generation = { 0 },
                    readIdentity = { identity },
                    saveIdentity = { identity = it },
                    readPins = { pins },
                    savePins = { pins = it },
                ),
            )

        fun message(text: String) = IrcMessage(command = "PRIVMSG", params = listOf(target, text))
    }

    @Test
    fun negotiatesAndEncryptsPrivateMessagesInBothDirections() {
        val alice = Peer("alice", "bob")
        val bob = Peer("bob", "alice")
        val before = requireNotNull(alice.session.outgoing(alice.message("held secret"), alice.nick, rules))
        assertFalse(before.sent)
        assertFalse(before.frames.any { it.params.last().contains("held secret") })
        exchange(alice, bob, fromFirst = before.frames)

        assertDelivery(alice, bob, "ratcheted hello 🔒")
        assertDelivery(bob, alice, "ratcheted reply")
        assertNotNull(alice.identity)
        assertNotNull(alice.pins)
        assertNotNull(bob.pins)
    }

    @Test
    fun negotiatesGroupKeyAndSignsMessages() {
        val alice = Peer("alice", "#secure")
        val bob = Peer("bob", "#secure")
        exchange(
            alice,
            bob,
            alice.session.begin(alice.target, alice.nick, rules),
            bob.session.begin(bob.target, bob.nick, rules),
        )
        assertDelivery(alice, bob, "signed channel message")
        assertDelivery(bob, alice, "signed reply")
        assertDelivery(alice, bob, "🌿".repeat(42))
    }

    @Test
    fun negotiatesGroupKeyWhenExistingChannelMembersEnableAgeAtDifferentTimes() {
        val primitives = BouncyCastleAgePrimitives()
        val aliceIdentity = AgeIdentity.generate(primitives).serialize()
        val bobIdentity = AgeIdentity.generate(primitives).serialize()
        for (firstNick in listOf("alice", "bob")) {
            val alice = Peer("alice", "#secure").apply { identity = aliceIdentity }
            val bob = Peer("bob", "#secure").apply { identity = bobIdentity }
            val (first, second) = if (firstNick == alice.nick) alice to bob else bob to alice
            second.enabled = false

            exchange(first, second, first.session.begin(first.target, first.nick, rules))
            second.enabled = true
            exchange(second, first, second.session.begin(second.target, second.nick, rules))

            assertDelivery(first, second, "message from the first member to enable AGE")
            assertDelivery(second, first, "reply from the second member to enable AGE")
        }
    }

    @Test
    fun rejectsDifferentKeysForPinnedPeersEvenIfTheyHaveAnotherKnownIdentity() {
        val primitives = BouncyCastleAgePrimitives()
        val pins = AgeStore(primitives)
        val alice = AgeIdentity.generate(primitives).publicBundle()
        val bob = AgeIdentity.generate(primitives).publicBundle()
        assertEquals(AgeStore.Result.PINNED_NEW, pins.observe("alice", alice))
        assertEquals(AgeStore.Result.PINNED_NEW, pins.observe("bob", bob))
        assertEquals(AgeStore.Result.CONFLICT_KEY_FOR_NICK, pins.observe("Alice", bob))
        assertTrue(pins.lookupByNick("alice")?.sigPub?.contentEquals(alice.sigPub) == true)
        assertTrue(pins.lookupByNick("bob")?.sigPub?.contentEquals(bob.sigPub) == true)
    }

    private fun assertDelivery(
        sender: Peer,
        receiver: Peer,
        text: String,
    ) {
        val plan = requireNotNull(sender.session.outgoing(sender.message(text), sender.nick, rules))
        assertTrue("expected encrypted data to be sent", plan.sent)
        assertTrue(plan.frames.isNotEmpty())
        assertTrue(plan.frames.all { it.params.last().startsWith("AGE ") })
        assertFalse(plan.frames.any { it.params.last().contains(text) })
        val events =
            plan.frames.mapNotNull {
                receiver.session.incoming(it.copy(source = Prefix(sender.nick)), receiver.nick, rules).event
            }
        assertEquals(listOf(text), events.map { it.params.last() })
        assertTrue(events.single().encrypted)
        assertNull(receiver.session.incoming(plan.frames.last().copy(source = Prefix(sender.nick)), receiver.nick, rules).event)
    }

    private fun exchange(
        first: Peer,
        second: Peer,
        fromFirst: List<IrcMessage>,
        fromSecond: List<IrcMessage> = emptyList(),
    ) {
        val queue = ArrayDeque<Pair<Peer, IrcMessage>>()
        fromFirst.forEach { queue.add(first to it) }
        fromSecond.forEach { queue.add(second to it) }
        repeat(80) {
            val (sender, frame) = queue.removeFirstOrNull() ?: return
            val receiver = if (sender === first) second else first
            val result = receiver.session.incoming(frame.copy(source = Prefix(sender.nick)), receiver.nick, rules)
            result.frames.forEach { queue.add(receiver to it) }
        }
        error("AGE negotiation did not settle")
    }
}
