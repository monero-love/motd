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
import io.github.trevarj.motd.data.prefs.SecureChatMode
import io.github.trevarj.motd.irc.crypto.Agm
import io.github.trevarj.motd.irc.crypto.age.AgeFingerprint
import io.github.trevarj.motd.irc.crypto.age.AgeIdentity
import io.github.trevarj.motd.irc.crypto.age.AgeIdentityConflict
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
    identityConflicts: List<AgeIdentityConflict>,
    onIdentityDecision: suspend (AgeIdentityConflict, Boolean) -> Unit,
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
    var mode by remember(networkId, target) { mutableStateOf<SecureChatMode?>(null) }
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
                    val selected = keys.selection(networkId, target)
                    selected.mode to selected.agmKey?.let(Agm::safetyNumber)
                }
            mode = selection.first
            fingerprint = selection.second
            if (mode == SecureChatMode.AGE) updateAgeFingerprints()
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            error = true
        } finally {
            busy = false
        }
    }

    suspend fun resolveIdentity(
        conflict: AgeIdentityConflict,
        trust: Boolean,
    ) {
        busy = true
        try {
            onIdentityDecision(conflict, trust)
            updateAgeFingerprints()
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
                val activeMode =
                    when (mode) {
                        SecureChatMode.AGM -> R.string.secure_chat_mode_agm
                        SecureChatMode.AGE -> R.string.secure_chat_mode_age
                        SecureChatMode.OFF -> R.string.secure_chat_mode_off
                        null -> null
                    }
                activeMode?.let { Text(stringResource(it), modifier = Modifier.testTag("secure_chat_active_mode")) }
                Text(stringResource(R.string.secure_chat_age_description))
                identityConflicts.firstOrNull()?.let { conflict ->
                    Text(stringResource(R.string.secure_chat_age_conflict, conflict.nick))
                    Text(stringResource(R.string.secure_chat_age_previous_identity, displayAgeFingerprint(conflict.previousFingerprint)))
                    Text(stringResource(R.string.secure_chat_age_new_identity, displayAgeFingerprint(conflict.newFingerprint)))
                    TextButton(enabled = !busy, onClick = { scope.launch { resolveIdentity(conflict, true) } }) {
                        Text(stringResource(R.string.secure_chat_age_trust_verified))
                    }
                    TextButton(enabled = !busy, onClick = { scope.launch { resolveIdentity(conflict, false) } }) {
                        Text(stringResource(R.string.secure_chat_age_keep_identity))
                    }
                }
                if (mode == SecureChatMode.AGE) {
                    ageIdentity?.let { Text(stringResource(R.string.secure_chat_age_identity, it)) }
                    agePeer?.let { Text(stringResource(R.string.secure_chat_age_peer, it)) }
                }
                TextButton(
                    enabled = !busy,
                    modifier = Modifier.testTag("secure_chat_age"),
                    onClick = {
                        busy = true
                        scope.launch {
                            val next = if (mode == SecureChatMode.AGE) SecureChatMode.OFF else SecureChatMode.AGE
                            try {
                                withContext(Dispatchers.IO) { keys.selectMode(networkId, target, next) }
                                mode = next
                                if (next == SecureChatMode.AGE) {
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
                    Text(stringResource(if (mode == SecureChatMode.AGE) R.string.secure_chat_age_disable else R.string.secure_chat_age_enable))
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
                if (fingerprint != null) {
                    if (mode != SecureChatMode.AGM) {
                        TextButton(
                            enabled = !busy,
                            modifier = Modifier.testTag("secure_chat_use_saved_agm"),
                            onClick = {
                                busy = true
                                scope.launch {
                                    try {
                                        withContext(Dispatchers.IO) { keys.selectMode(networkId, target, SecureChatMode.AGM) }
                                        mode = SecureChatMode.AGM
                                        error = false
                                    } catch (cancelled: CancellationException) {
                                        throw cancelled
                                    } catch (_: Exception) {
                                        error = true
                                    } finally {
                                        busy = false
                                    }
                                }
                            },
                        ) { Text(stringResource(R.string.secure_chat_use_saved_agm)) }
                    }
                    TextButton(enabled = !busy, modifier = Modifier.testTag("secure_chat_remove_agm"), onClick = {
                        busy = true
                        scope.launch {
                            try {
                                withContext(Dispatchers.IO) { keys.forgetAgm(networkId, target) }
                                if (mode == SecureChatMode.AGM) mode = SecureChatMode.OFF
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
                        withContext(Dispatchers.IO) { keys.saveAgm(networkId, target, key) }
                        fingerprint = Agm.safetyNumber(key)
                        mode = SecureChatMode.AGM
                        draft = ""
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

private fun displayAgeFingerprint(hex: String): String = AgeFingerprint.display(hex.chunked(2).map { it.toInt(16).toByte() }.toByteArray())
