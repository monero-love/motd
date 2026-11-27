package io.github.trevarj.motd.irc.crypto.age

/** Session-scoped reassembly for one type of AGE chunk, with a fixed lifetime from the first part. */
internal class AgeChunkReassembly(
    private val clockMillis: () -> Long,
) {
    private data class Key(
        val channel: String,
        val sender: String,
        val id: String,
    )

    private class Entry(
        val startedAt: Long,
        val parts: Array<String?>,
    )

    private val entries = HashMap<Key, Entry>()

    fun removeChannel(channel: String) {
        entries.keys.removeAll { it.channel == channel }
    }

    fun accept(
        channel: String,
        sender: String,
        line: String,
    ): String? {
        val tokens = line.split(' ', limit = 6)
        if (tokens.size < 5) return null
        val index = tokens[3].substringBefore('/').toIntOrNull() ?: return null
        val size = tokens[3].substringAfter('/', "").toIntOrNull() ?: return null
        if (size !in 1..AgeWire.FRAG_MAX || index !in 1..size || tokens[4].length > AgeWire.CHUNK) return null

        val now = clockMillis()
        entries.values.removeAll { now - it.startedAt >= TIMEOUT_MS }
        val key = Key(channel, sender.lowercase(), tokens[2])
        val entry =
            entries[key] ?: run {
                if (size == 1) return tokens[4]
                if (entries.size >= MAX_ENTRIES ||
                    entries.keys.count { it.channel == channel } >= MAX_PER_CHANNEL ||
                    entries.keys.count { it.sender == key.sender } >= MAX_PER_SENDER
                ) {
                    return null
                }
                Entry(now, arrayOfNulls(size)).also { entries[key] = it }
            }
        if (entry.parts.size != size) return null
        entry.parts[index - 1] = tokens[4]
        if (entry.parts.any { it == null }) return null
        entries.remove(key)
        return entry.parts.joinToString("")
    }

    private companion object {
        const val TIMEOUT_MS = 60_000L
        const val MAX_ENTRIES = 32
        const val MAX_PER_CHANNEL = 16
        const val MAX_PER_SENDER = 8
    }
}
