package io.github.trevarj.motd.service

import android.content.Context
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import io.github.trevarj.motd.data.db.MotdDatabase
import io.github.trevarj.motd.data.db.ScheduledMessageDao
import io.github.trevarj.motd.data.db.ScheduledMessageEntity
import io.github.trevarj.motd.data.db.ScheduledMessageState
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import java.io.IOException

@RunWith(RobolectricTestRunner::class)
class ScheduledDispatchOutcomesTest {
    @Test fun failedOutcomeWriteRetriesTheSameRevisionWithoutAnotherDispatch() =
        runTest {
            val context = ApplicationProvider.getApplicationContext<Context>()
            val db = Room.inMemoryDatabaseBuilder(context, MotdDatabase::class.java).allowMainThreadQueries().build()
            try {
                val dao = db.scheduledMessageDao()
                val message =
                    ScheduledMessageEntity(
                        bufferId = 1,
                        networkId = 1,
                        networkName = "network",
                        target = "#chat",
                        membershipCycle = null,
                        text = "hello",
                        dueAt = null,
                        zoneId = null,
                        state = ScheduledMessageState.SENDING,
                    )
                val id = dao.insert(message)
                var writes = 0
                val unreliableDao =
                    object : ScheduledMessageDao by dao {
                        override suspend fun remove(
                            id: Long,
                            revision: Long,
                            state: ScheduledMessageState,
                        ): Int {
                            if (++writes == 1) throw IOException("transient database write failure")
                            return dao.remove(id, revision, state)
                        }
                    }
                val outcomes = ScheduledDispatchOutcomes(unreliableDao)
                outcomes.record(message.copy(id = id), ScheduledDispatch.SENT)

                assertTrue(runCatching { outcomes.flush() }.exceptionOrNull() is IOException)
                assertEquals(ScheduledMessageState.SENDING, dao.all().single().state)
                outcomes.flush()
                outcomes.flush()

                assertTrue(dao.all().isEmpty())
                assertEquals(2, writes)
            } finally {
                db.close()
            }
        }
}
