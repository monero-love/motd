package io.github.trevarj.motd.ui.chat

import android.content.ClipData
import android.content.ClipboardManager
import android.os.PersistableBundle
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.PasswordVisualTransformation
import io.github.trevarj.motd.R
import io.github.trevarj.motd.data.prefs.ChatEncryptionKeys
import io.github.trevarj.motd.irc.crypto.Agm
import io.github.trevarj.motd.irc.crypto.age.AgeFingerprint
import io.github.trevarj.motd.irc.crypto.age.AgeIdentity
import io.github.trevarj.motd.irc.crypto.age.AgeStore
import io.github.trevarj.motd.irc.crypto.age.BouncyCastleAgePrimitives
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@Composable
internal fun SecureChatDialog(
    networkId: Long,
    target: String,
    query: Boolean,
    onAgeEnabled: suspend () -> Unit,
    dismiss: () -> Unit,
) {
    val context = LocalContext.current
    val keys = remember(context) { ChatEncryptionKeys(context.applicationContext) }
    val scope = rememberCoroutineScope()
    var draft by remember(networkId, target) { mutableStateOf("") }
    var fingerprint by remember(networkId, target) { mutableStateOf<String?>(null) }
    var busy by remember(networkId, target) { mutableStateOf(true) }
    var error by remember(networkId, target) { mutableStateOf(false) }
    var available by remember(networkId, target) { mutableStateOf(false) }
    var ageEnabled by remember(networkId, target) { mutableStateOf(false) }
    var ageIdentity by remember(networkId, target) { mutableStateOf<String?>(null) }
    var agePeer by remember(networkId, target) { mutableStateOf<String?>(null) }

    suspend fun updateAgeFingerprints() {
        val identities =
            withContext(Dispatchers.IO) {
                val primitives = BouncyCastleAgePrimitives()
                val self = keys.readAgeIdentity(networkId)?.let { AgeIdentity.deserialize(it).publicBundle() }
                val peer = if (query) AgeStore(primitives, { keys.readAgePins(networkId) }).lookupByNick(target) else null
                self?.let { AgeFingerprint.display(AgeFingerprint.of(primitives, it)) } to
                    peer?.let { AgeFingerprint.display(AgeFingerprint.of(primitives, it)) }
            }
        ageIdentity = identities.first
        agePeer = identities.second
    }

    LaunchedEffect(networkId, target) {
        try {
            val selection =
                withContext(Dispatchers.IO) {
                    keys.isAgeEnabled(networkId, target) to keys.read(networkId, target)?.let(Agm::safetyNumber)
                }
            ageEnabled = selection.first
            fingerprint = selection.second
            if (ageEnabled) updateAgeFingerprints()
            available = true
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            error = true
        } finally {
            busy = false
        }
    }

    AlertDialog(
        onDismissRequest = dismiss,
        title = { Text(stringResource(R.string.secure_chat_title)) },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState())) {
                Text(stringResource(R.string.secure_chat_age_description))
                if (ageEnabled) {
                    ageIdentity?.let { Text(stringResource(R.string.secure_chat_age_identity, it)) }
                    agePeer?.let { Text(stringResource(R.string.secure_chat_age_peer, it)) }
                }
                TextButton(
                    enabled = !busy,
                    modifier = Modifier.testTag("secure_chat_age"),
                    onClick = {
                        busy = true
                        scope.launch {
                            val enable = !ageEnabled
                            try {
                                withContext(Dispatchers.IO) { keys.setAgeEnabled(networkId, target, enable) }
                                ageEnabled = enable
                                if (enable) {
                                    onAgeEnabled()
                                    updateAgeFingerprints()
                                }
                            } catch (cancelled: CancellationException) {
                                throw cancelled
                            } catch (_: Exception) {
                                error = true
                            } finally {
                                busy = false
                            }
                        }
                    },
                ) {
                    Text(stringResource(if (ageEnabled) R.string.secure_chat_age_disable else R.string.secure_chat_age_enable))
                }
                Text(stringResource(R.string.secure_chat_agm_description))
                fingerprint?.let { Text(stringResource(R.string.secure_chat_fingerprint, it)) }
                OutlinedTextField(
                    value = draft,
                    onValueChange = {
                        draft = it.take(128)
                        error = false
                    },
                    label = { Text(stringResource(R.string.secure_chat_key)) },
                    visualTransformation = PasswordVisualTransformation(),
                    singleLine = true,
                    isError = error,
                    modifier = Modifier.testTag("secure_chat_key"),
                )
                if (error) Text(stringResource(R.string.secure_chat_key_error))
                TextButton(enabled = !busy, onClick = {
                    draft = Agm.generateKey()
                    error = false
                }) {
                    Text(stringResource(R.string.secure_chat_generate))
                }
                if (draft.isNotBlank()) {
                    val label = stringResource(R.string.secure_chat_key)
                    TextButton(onClick = {
                        val clip = ClipData.newPlainText(label, draft)
                        clip.description.extras = PersistableBundle().apply { putBoolean("android.content.extra.IS_SENSITIVE", true) }
                        context.getSystemService(ClipboardManager::class.java)?.setPrimaryClip(clip)
                    }) {
                        Text(stringResource(R.string.secure_chat_copy))
                    }
                }
                if (available && fingerprint != null) {
                    TextButton(enabled = !busy, modifier = Modifier.testTag("secure_chat_remove_agm"), onClick = {
                        busy = true
                        scope.launch {
                            try {
                                withContext(Dispatchers.IO) { keys.remove(networkId, target) }
                                fingerprint = null
                            } catch (cancelled: CancellationException) {
                                throw cancelled
                            } catch (_: Exception) {
                                error = true
                            } finally {
                                busy = false
                            }
                        }
                    }) {
                        Text(stringResource(R.string.secure_chat_remove))
                    }
                }
            }
        },
        confirmButton = {
            TextButton(enabled = !busy && draft.isNotBlank(), modifier = Modifier.testTag("secure_chat_apply"), onClick = {
                val key =
                    try {
                        Agm.decodeKey(draft)
                    } catch (_: IllegalArgumentException) {
                        error = true
                        return@TextButton
                    }
                busy = true
                scope.launch {
                    try {
                        withContext(Dispatchers.IO) {
                            keys.save(networkId, target, key)
                            if (ageEnabled) keys.setAgeEnabled(networkId, target, false)
                        }
                        fingerprint = Agm.safetyNumber(key)
                        ageEnabled = false
                        draft = ""
                        available = true
                    } catch (cancelled: CancellationException) {
                        throw cancelled
                    } catch (_: Exception) {
                        error = true
                    } finally {
                        key.fill(0)
                        busy = false
                    }
                }
            }) {
                Text(stringResource(R.string.secure_chat_enable))
            }
        },
        dismissButton = {
            TextButton(onClick = dismiss, modifier = Modifier.testTag("secure_chat_close")) {
                Text(stringResource(R.string.secure_chat_close))
            }
        },
    )
}
