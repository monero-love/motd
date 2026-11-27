package io.github.trevarj.motd.irc.crypto

import io.github.trevarj.motd.irc.crypto.age.AgeChannel
import io.github.trevarj.motd.irc.crypto.age.AgeChatConfiguration
import io.github.trevarj.motd.irc.crypto.age.AgeChatSession
import io.github.trevarj.motd.irc.crypto.age.AgeIdentity
import io.github.trevarj.motd.irc.crypto.age.AgeStore
import io.github.trevarj.motd.irc.crypto.age.AgeWire
import io.github.trevarj.motd.irc.crypto.age.BouncyCastleAgePrimitives
import io.github.trevarj.motd.irc.crypto.age.acceptsAgeGroupKeyVersion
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
        val otherTargets = mutableSetOf<String>()
        val generations = mutableMapOf<String, Long>()
        val session =
            AgeChatSession(
                AgeChatConfiguration(
                    enabled = { enabled && (it == target || it in otherTargets) },
                    generation = { generations[it] ?: 0L },
                    readIdentity = { identity },
                    saveIdentity = { identity = it },
                    readPins = { pins },
                    savePins = { pins = it },
                    claimSequence = ::reserveSequence,
                ),
            )

        private var next = 0

        private fun reserveSequence(): Int {
            val sequence =
                maxOf(
                    next,
                    io.github.trevarj.motd.irc.crypto.age.AgeChannel
                        .initialSendSeq(System.currentTimeMillis()),
                )
            next = sequence + 1
            return sequence
        }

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

    @Test
    fun aKnownChannelMemberRenegotiatesAfterResetAndUsesAReservedSequence() {
        val alice = Peer("alice", "#secure")
        val bob = Peer("bob", "#secure")
        exchange(alice, bob, alice.session.begin(alice.target, alice.nick, rules), bob.session.begin(bob.target, bob.nick, rules))
        val first = requireNotNull(bob.session.outgoing(bob.message("before reset"), bob.nick, rules))
        val firstSequence =
            requireNotNull(
                AgeWire.parseChat(
                    first.frames
                        .last()
                        .params
                        .last(),
                ),
            ).seq
        bob.session.reset()
        exchange(bob, alice, bob.session.begin(bob.target, bob.nick, rules))
        assertDelivery(alice, bob, "after reset")
        val second = requireNotNull(bob.session.outgoing(bob.message("after reset reply"), bob.nick, rules))
        val secondSequence =
            requireNotNull(
                AgeWire.parseChat(
                    second.frames
                        .last()
                        .params
                        .last(),
                ),
            ).seq
        assertTrue(secondSequence > firstSequence)
    }

    @Test
    fun anEstablishedPrivateConversationRecoversAfterEitherPeerResets() {
        val alice = Peer("alice", "bob")
        val bob = Peer("bob", "alice")
        exchange(alice, bob, alice.session.begin(alice.target, alice.nick, rules), bob.session.begin(bob.target, bob.nick, rules))
        for ((restarted, remaining) in listOf(alice to bob, bob to alice)) {
            restarted.session.reset()
            exchange(restarted, remaining, restarted.session.begin(restarted.target, restarted.nick, rules))
            assertDelivery(restarted, remaining, "sent after reconnect")
            assertDelivery(remaining, restarted, "reply after reconnect")
        }
    }

    @Test
    fun changingAnotherRoomDoesNotResetAnEstablishedGroup() {
        val alice = Peer("alice", "#secure").apply { otherTargets += "#other" }
        val bob = Peer("bob", "#secure")
        exchange(alice, bob, alice.session.begin(alice.target, alice.nick, rules), bob.session.begin(bob.target, bob.nick, rules))
        alice.generations["#other"] = 1
        alice.session.begin("#other", alice.nick, rules)
        assertDelivery(alice, bob, "existing group key")
        assertDelivery(bob, alice, "existing group reply")
    }

    @Test
    fun channelCaseVariantUsesTheExistingSecureConversation() {
        val alice = Peer("alice", "#secure")
        val bob = Peer("bob", "#secure")
        exchange(alice, bob, alice.session.begin(alice.target, alice.nick, rules), bob.session.begin("#Secure", bob.nick, rules))
        val outgoing =
            requireNotNull(
                alice.session.outgoing(
                    IrcMessage(command = "PRIVMSG", params = listOf("#Secure", "case-variant target")),
                    alice.nick,
                    rules,
                ),
            )
        val received =
            outgoing.frames.mapNotNull {
                bob.session.incoming(it.copy(source = Prefix(alice.nick)), bob.nick, rules).event
            }
        assertEquals(listOf("case-variant target"), received.map { it.params.last() })
        assertTrue(received.single().encrypted)
    }

    @Test
    fun explicitlyTrustingTheDisplayedReplacementResumesPrivateNegotiation() {
        val alice = Peer("alice", "bob")
        val bob = Peer("bob", "alice")
        exchange(alice, bob, alice.session.begin(alice.target, alice.nick, rules), bob.session.begin(bob.target, bob.nick, rules))
        val replacement = Peer("bob", "alice")
        exchange(replacement, alice, replacement.session.begin(replacement.target, replacement.nick, rules))
        val conflict =
            alice.session.conflicts.value
                .single()
        assertTrue(alice.session.resolveIdentityConflict(conflict.copy(newFingerprint = "different"), true, rules).isEmpty())
        exchange(alice, replacement, alice.session.resolveIdentityConflict(conflict, true, rules))
        assertTrue(
            alice.session.conflicts.value
                .isEmpty(),
        )
        assertDelivery(alice, replacement, "verified replacement")
    }

    @Test
    fun acceptsOnlyNewerGroupKeysAndConsistentReseals() {
        val retired = ByteArray(32) { 1 }
        val current = ByteArray(32) { 2 }
        val next = ByteArray(32) { 3 }
        assertFalse(acceptsAgeGroupKeyVersion(20, current, 19, retired))
        assertFalse(acceptsAgeGroupKeyVersion(20, current, 20, retired))
        assertTrue(acceptsAgeGroupKeyVersion(20, current, 20, current.copyOf()))
        assertTrue(acceptsAgeGroupKeyVersion(20, current, 21, next))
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
