package io.github.trevarj.motd.audio

import android.os.SystemClock
import android.util.LruCache
import io.github.trevarj.motd.di.ApplicationScope
import io.github.trevarj.motd.di.IoDispatcher
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.async
import okhttp3.Request
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit
import javax.inject.Inject
import javax.inject.Singleton

data class CachedAudioMetadata(
    val metadata: AudioMetadata?,
)

interface AudioMetadataRepository {
    fun cached(
        url: String,
        networkId: Long?,
    ): CachedAudioMetadata? = null

    suspend fun metadata(
        url: String,
        networkId: Long?,
    ): AudioMetadata?
}

@Singleton
class AudioMetadataRepositoryImpl
    @Inject
    constructor(
        private val mediaHttp: NetworkMediaHttp,
        @ApplicationScope private val applicationScope: CoroutineScope,
        @IoDispatcher private val ioDispatcher: CoroutineDispatcher,
    ) : AudioMetadataRepository {
        private val cache = LruCache<CacheKey, Holder>(CACHE_SIZE)
        private val inFlight = ConcurrentHashMap<CacheKey, Deferred<Holder>>()

        override fun cached(
            url: String,
            networkId: Long?,
        ): CachedAudioMetadata? =
            synchronized(cache) {
                cache
                    .get(CacheKey(networkId, url))
                    ?.takeIf { it.value != null || SystemClock.elapsedRealtime() < it.expiresAt }
                    ?.let { CachedAudioMetadata(it.value) }
            }

        override suspend fun metadata(
            url: String,
            networkId: Long?,
        ): AudioMetadata? {
            if (networkId == null || !isExtensionlessHttpsAudioCandidate(url)) return null
            cached(url, networkId)?.let { return it.metadata }
            return sharedFetch(CacheKey(networkId, url)).await().value
        }

        private fun sharedFetch(key: CacheKey): Deferred<Holder> {
            val created =
                applicationScope.async(ioDispatcher, start = CoroutineStart.LAZY) {
                    val result =
                        try {
                            head(key)
                        } catch (cancelled: CancellationException) {
                            throw cancelled
                        } catch (_: Exception) {
                            null
                        }
                    Holder(result, SystemClock.elapsedRealtime() + NEGATIVE_CACHE_MS).also { holder ->
                        synchronized(cache) { cache.put(key, holder) }
                    }
                }
            val existing = inFlight.putIfAbsent(key, created)
            if (existing != null) {
                created.cancel()
                return existing
            }
            created.invokeOnCompletion { inFlight.remove(key, created) }
            return created
        }

        private fun head(key: CacheKey): AudioMetadata? {
            val request =
                Request
                    .Builder()
                    .url(key.url)
                    .head()
                    .header("Accept", "audio/*")
                    .header("User-Agent", USER_AGENT)
                    .build()
            val call = mediaHttp.callFactory(key.networkId).newCall(request)
            call.timeout().timeout(TIMEOUT_MS, TimeUnit.MILLISECONDS)
            return call.execute().use { response ->
                if (!response.isSuccessful) return@use null
                val mime =
                    response
                        .header("Content-Type")
                        ?.substringBefore(';')
                        ?.trim()
                        ?.lowercase()
                if (mime?.startsWith("audio/") != true) return@use null
                AudioMetadata(
                    url = response.request.url.toString(),
                    mimeType = mime,
                    sizeBytes = response.header("Content-Length")?.toLongOrNull()?.takeIf { it >= 0 },
                )
            }
        }

        private data class CacheKey(
            val networkId: Long?,
            val url: String,
        )

        private class Holder(
            val value: AudioMetadata?,
            val expiresAt: Long,
        )

        private companion object {
            const val CACHE_SIZE = 256
            const val TIMEOUT_MS = 5_000L
            const val NEGATIVE_CACHE_MS = 30_000L
            const val USER_AGENT = "motd-Android (https://github.com/trevarj/motd)"
        }
    }
