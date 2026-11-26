/*
 * HexDroidIRC - An IRC Client for Android
 * Copyright (C) 2026 boxlabs
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */
package io.github.trevarj.motd.irc.crypto.age

/**
 * A long-term identity: independent Ed25519 (signing) and X25519 (DH) keypairs, held as 32-byte
 * seeds. Never logged or serialised except through the caller’s encrypted store.
 */
class AgeIdentity(
    val sigSeed: ByteArray,
    val sigPub: ByteArray,
    val dhSeed: ByteArray,
    val dhPub: ByteArray,
) {
    /** Public half only — safe to share / pin. */
    fun publicBundle(): AgePublicIdentity = AgePublicIdentity(sigPub, dhPub)

    /** Serialise the FULL (private) identity for the caller’s encrypted store to wrap. */
    fun serialize(): ByteArray =
        AgeCodec
            .Writer()
            .u32(VERSION)
            .bytes(sigSeed)
            .bytes(sigPub)
            .bytes(dhSeed)
            .bytes(dhPub)
            .build()

    companion object {
        const val VERSION = 1

        fun generate(p: AgePrimitives): AgeIdentity {
            val sigSeed = p.generateSeed()
            val dhSeed = p.generateSeed()
            return AgeIdentity(sigSeed, p.signingPublicKey(sigSeed), dhSeed, p.dhPublicKey(dhSeed))
        }

        fun deserialize(bytes: ByteArray): AgeIdentity {
            val r = AgeCodec.Reader(bytes)
            val v = r.u32()
            if (v != VERSION) throw AgeException("identity version $v unsupported")
            return AgeIdentity(r.bytes(), r.bytes(), r.bytes(), r.bytes())
        }
    }
}

/** The public half of an identity: what you pin for a peer. */
class AgePublicIdentity(
    val sigPub: ByteArray,
    val dhPub: ByteArray,
) {
    fun serialize(): ByteArray =
        AgeCodec
            .Writer()
            .bytes(sigPub)
            .bytes(dhPub)
            .build()

    companion object {
        fun deserialize(b: ByteArray): AgePublicIdentity {
            val r = AgeCodec.Reader(b)
            return AgePublicIdentity(r.bytes(), r.bytes())
        }
    }
}

/**
 * TOFU pin store (spec §3). Pins peers BY KEY (fingerprint), not by nick
 * Surfaces the security-relevant transitions so the UI can warn.
 *
 * Persistence is injected ([persist]/[restore]) so this stays testable; back it with a
 * small file or your settings store. Entries are keyed by fingerprint hex.
 */
class AgeStore(
    private val p: AgePrimitives,
    private val restore: () -> ByteArray? = { null },
    private val persist: (ByteArray) -> Unit = {},
) {
    data class Pin(
        val identity: AgePublicIdentity,
        var lastNick: String,
        var verified: Boolean,
    )

    private val pins = LinkedHashMap<String, Pin>() // fpHex -> pin

    init {
        load()
    }

    enum class Result { PINNED_NEW, MATCH, NICK_UPDATED, CONFLICT_KEY_FOR_NICK }

    /**
     * Record a peer's announced identity under [nick]:
     *   PINNED_NEW             first sight of this key, pinned (TOFU)
     *   MATCH                  already pinned under this nick
     *   NICK_UPDATED           already pinned, now under another nick
     *   CONFLICT_KEY_FOR_NICK  a different key for a pinned nick; the caller must warn and not
     *     trust it
     */
    fun observe(
        nick: String,
        identity: AgePublicIdentity,
    ): Result {
        val fp = AgeFingerprint.hex(AgeFingerprint.of(p, identity))
        if (pins.any { (known, pin) -> known != fp && pin.lastNick.equals(nick, ignoreCase = true) }) {
            return Result.CONFLICT_KEY_FOR_NICK
        }
        val existing = pins[fp]
        if (existing != null) {
            return if (existing.lastNick.equals(nick, ignoreCase = true)) {
                Result.MATCH
            } else {
                existing.lastNick = nick
                save()
                Result.NICK_UPDATED
            }
        }
        if (pins.size >= MAX_PINS) throw AgeException("identity pin limit reached")
        pins[fp] = Pin(identity, nick, verified = false)
        save()
        return Result.PINNED_NEW
    }

    /**
     * Pin [identity] for [nick] after the user has explicitly accepted it, overriding the
     * conflict that [observe] refused to resolve on its own. Any older pin still bound to [nick]
     * is dropped, so a nick maps to exactly one key and a stale key cannot linger and re-verify.
     * Only ever call this from a path where a human actually agreed.
     */
    fun pinConfirmed(
        nick: String,
        identity: AgePublicIdentity,
    ) {
        val fp = AgeFingerprint.hex(AgeFingerprint.of(p, identity))
        pins.entries.removeAll { (f, pin) -> f != fp && pin.lastNick.equals(nick, ignoreCase = true) }
        pins[fp] = Pin(identity, nick, verified = false)
        save()
    }

    /** Fingerprint currently pinned for [nick], if any. */
    fun fingerprintForNick(nick: String): String? = pins.entries.firstOrNull { it.value.lastNick.equals(nick, ignoreCase = true) }?.key

    fun lookupByFingerprint(fpHex: String): AgePublicIdentity? = pins[fpHex]?.identity

    /** The pinned fingerprint whose signing key is [sigPub], or null if none is pinned. Lets an
     *  invite adopter turn the payload's hostSigPub back into the host's fingerprint (the invite
     *  proves the signing key but a fingerprint hashes BOTH keys, so it cannot be derived from
     *  the payload alone). */
    fun fingerprintForSigPub(sigPub: ByteArray): String? = pins.entries.firstOrNull { p.constantTimeEquals(it.value.identity.sigPub, sigPub) }?.key

    /** Returns null if NO pin or if MULTIPLE keys claim this nick (a conflict — caller must
     *  resolve by fingerprint, never guess which key is real). */
    fun lookupByNick(nick: String): AgePublicIdentity? {
        val matches = pins.values.filter { it.lastNick.equals(nick, ignoreCase = true) }
        return if (matches.size == 1) matches[0].identity else null
    }

    fun isVerified(fpHex: String): Boolean = pins[fpHex]?.verified == true

    /** Call after the user compares fingerprints out of band. */
    fun markVerified(fpHex: String) {
        pins[fpHex]?.let {
            it.verified = true
            save()
        }
    }

    private fun save() {
        val w = AgeCodec.Writer().u32(pins.size)
        for ((fp, pin) in pins) {
            w
                .str(fp)
                .bytes(pin.identity.serialize())
                .str(pin.lastNick)
                .u32(if (pin.verified) 1 else 0)
        }
        persist(w.build())
    }

    private fun load() {
        val data = restore() ?: return
        val r = AgeCodec.Reader(data)
        val count = r.u32()
        if (count !in 0..MAX_PINS) throw AgeException("invalid identity pin count")
        repeat(count) {
            val fp = r.str()
            val id = AgePublicIdentity.deserialize(r.bytes())
            val nick = r.str()
            val verified = r.u32() == 1
            pins[fp] = Pin(id, nick, verified)
        }
    }

    private companion object {
        const val MAX_PINS = 2048
    }
}

/**
 * Build and verify the signed `AGE IDENT` announcement: `AGE IDENT 1 <b64(edPub)> <b64(dhPub)>
 * <createdAt> <b64(sig)>`, where the Ed25519 signature covers all three fields so the DH key can't
 * be swapped in transit. The verified identity goes to [AgeStore.observe].
 */
object AgeIdent {
    private val LABEL = "hexdroid/+AGE/ident/v1".encodeToByteArray()

    private fun preimage(
        edPub: ByteArray,
        dhPub: ByteArray,
        createdAt: Long,
    ): ByteArray =
        AgeCodec
            .Writer()
            .bytes(LABEL)
            .bytes(edPub)
            .bytes(dhPub)
            .u64(createdAt)
            .build()

    data class Parsed(
        val identity: AgePublicIdentity,
        val createdAt: Long,
    )

    /** Build the signed `AGE IDENT` line announcing [me]. */
    fun announce(
        p: AgePrimitives,
        me: AgeIdentity,
        createdAt: Long,
    ): String {
        val sig = p.sign(me.sigSeed, preimage(me.sigPub, me.dhPub, createdAt))
        return AgeWire.ident(me.sigPub, me.dhPub, createdAt, sig)
    }

    /**
     * Parse + verify an inbound `AGE IDENT` line. Returns null — meaning **do not pin** — if the
     * line is malformed or the signature doesn't bind (edPub, dhPub, createdAt). On success the
     * caller passes [Parsed.identity] to [AgeStore.observe] and acts on the returned transition.
     */
    fun parse(
        p: AgePrimitives,
        line: String,
    ): Parsed? {
        val t = line.trim().split(' ')
        if (t.size != 7 || t[0] != "AGE" || t[1] != "IDENT" || t[2] != "1") return null
        val ed = runCatching { AgeCodec.unb64(t[3]) }.getOrNull() ?: return null
        val dh = runCatching { AgeCodec.unb64(t[4]) }.getOrNull() ?: return null
        val createdAt = t[5].toLongOrNull() ?: return null
        val sig = runCatching { AgeCodec.unb64(t[6]) }.getOrNull() ?: return null
        if (!p.verify(ed, preimage(ed, dh, createdAt), sig)) return null
        return Parsed(AgePublicIdentity(ed, dh), createdAt)
    }
}
