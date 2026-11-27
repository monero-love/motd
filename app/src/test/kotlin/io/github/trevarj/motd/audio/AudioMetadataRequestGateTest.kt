package io.github.trevarj.motd.audio

import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.shadows.ShadowSystemClock
import java.time.Duration

@RunWith(RobolectricTestRunner::class)
class AudioMetadataRequestGateTest {
    @Test
    fun missingNetworkIdentityOrRouteFailsClosed() =
        runTest {
            var routeLookups = 0
            val repository =
                AudioMetadataRepositoryImpl(
                    mediaHttp =
                        NetworkMediaHttp({
                            routeLookups++
                            null
                        }),
                    applicationScope = backgroundScope,
                    ioDispatcher = StandardTestDispatcher(testScheduler),
                )

            assertNull(repository.metadata("https://example.test/audio", null))
            assertEquals(0, routeLookups)
            assertNull(repository.metadata("https://example.test/other-audio", 7))
            assertEquals(1, routeLookups)
        }

    @Test
    fun negativeResultsAreNetworkScopedAndExpire() =
        runTest {
            val routes = mutableListOf<Long>()
            val repository =
                AudioMetadataRepositoryImpl(
                    NetworkMediaHttp({ id ->
                        routes.add(id)
                        null
                    }),
                    backgroundScope,
                    StandardTestDispatcher(testScheduler),
                )
            val url = "https://example.test/audio"
            assertNull(repository.metadata(url, 7))
            assertEquals(CachedAudioMetadata(null), repository.cached(url, 7))
            assertNull(repository.cached(url, 8))
            assertNull(repository.metadata(url, 7))
            assertNull(repository.metadata(url, 8))
            assertEquals(listOf(7L, 8L), routes)

            ShadowSystemClock.advanceBy(Duration.ofSeconds(31))
            assertNull(repository.cached(url, 7))
            assertNull(repository.metadata(url, 7))
            assertEquals(listOf(7L, 8L, 7L), routes)
        }
}
