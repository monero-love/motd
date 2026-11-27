package io.github.trevarj.motd.irc.crypto.age

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class AgeChunkReassemblyTest {
    @Test fun incompletePartsExpireWithoutExtendingTheirLifetime() {
        var now = 0L
        val chunks = AgeChunkReassembly { now }
        assertNull(chunks.accept("#one", "nick", "AGE FRAG a 1/2 old"))
        now = 59_000L
        assertNull(chunks.accept("#one", "nick", "AGE FRAG a 1/2 old"))
        now = 60_000L
        assertNull(chunks.accept("#one", "nick", "AGE FRAG a 2/2 end"))
        assertEquals("newend", chunks.accept("#one", "nick", "AGE FRAG a 1/2 new"))
    }

    @Test fun senderAndRoomQuotasLeaveSpaceForAnotherConversation() {
        val chunks = AgeChunkReassembly { 0 }
        for (index in 0..7) {
            assertNull(chunks.accept("#one", "sameNick", "AGE INVITE a$index 1/2 part"))
        }
        assertNull(chunks.accept("#two", "SAMENICK", "AGE INVITE limited 1/2 part"))
        assertNull(chunks.accept("#two", "SAMENICK", "AGE INVITE limited 2/2 end"))
        for (index in 0..9) {
            assertNull(chunks.accept("#one", "nick$index", "AGE INVITE b$index 1/2 part"))
        }
        assertNull(chunks.accept("#one", "nick9", "AGE INVITE b9 2/2 end"))
        assertNull(chunks.accept("#two", "otherNick", "AGE INVITE c 1/2 good"))
        assertEquals("goodend", chunks.accept("#two", "otherNick", "AGE INVITE c 2/2 end"))
    }
}
