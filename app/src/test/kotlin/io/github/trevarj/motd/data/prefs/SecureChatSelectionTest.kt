package io.github.trevarj.motd.data.prefs

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SecureChatSelectionTest {
    private val key = ByteArray(32) { it.toByte() }

    @Test
    fun legacyAgmKeyBeatsAnOldAgeMarker() {
        val selected = SecureChatSelection.decode(key) { true }
        assertEquals(SecureChatMode.AGM, selected.mode)
        assertArrayEquals(key, selected.agmKey)
        assertEquals(SecureChatMode.AGE, SecureChatSelection.decode(null) { true }.mode)
    }

    @Test
    fun explicitModePersistsWithOneRecordAndKeepsTheSavedKey() {
        for (mode in SecureChatMode.entries) {
            val selected = SecureChatSelection.decode(SecureChatSelection(mode, key).encode()) { true }
            assertEquals(mode, selected.mode)
            assertArrayEquals(key, selected.agmKey)
        }
        val turnedOff = SecureChatSelection.decode(SecureChatSelection(SecureChatMode.OFF, null).encode()) { true }
        assertEquals(SecureChatMode.OFF, turnedOff.mode)
        assertNull(turnedOff.agmKey)
        assertTrue(runCatching { SecureChatSelection.decode(byteArrayOf(1)) { true } }.isFailure)
    }
}
