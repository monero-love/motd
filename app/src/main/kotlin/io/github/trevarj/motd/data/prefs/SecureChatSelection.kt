package io.github.trevarj.motd.data.prefs

internal enum class SecureChatMode(
    val code: Byte,
) {
    OFF(0),
    AGM(1),
    AGE(2),
}

internal data class SecureChatSelection(
    val mode: SecureChatMode,
    val agmKey: ByteArray?,
) {
    init {
        require(agmKey == null || agmKey.size == KEY_BYTES)
        require(mode != SecureChatMode.AGM || agmKey != null)
    }

    fun encode(): ByteArray = byteArrayOf(mode.code) + (agmKey ?: byteArrayOf())

    companion object {
        private const val KEY_BYTES = 32

        fun decode(
            record: ByteArray?,
            legacyAge: () -> Boolean,
        ): SecureChatSelection {
            if (record == null) return SecureChatSelection(if (legacyAge()) SecureChatMode.AGE else SecureChatMode.OFF, null)
            // The old format was a raw AGM key. Prefer it even if an old AGE marker also exists.
            if (record.size == KEY_BYTES) return SecureChatSelection(SecureChatMode.AGM, record)
            require(record.size == 1 || record.size == 1 + KEY_BYTES)
            val mode = SecureChatMode.entries.single { it.code == record[0] }
            return SecureChatSelection(mode, record.copyOfRange(1, record.size).takeIf { it.isNotEmpty() })
        }
    }
}
