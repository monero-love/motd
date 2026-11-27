package io.github.trevarj.motd.ui.chat

import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import io.github.trevarj.motd.UiDispatcherResetRule
import io.github.trevarj.motd.irc.crypto.age.AgeIdentityConflict
import io.github.trevarj.motd.ui.theme.MotdTheme
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.GraphicsMode

@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class SecureChatDialogUiTest {
    @get:Rule(order = 1)
    val uiDispatcher = UiDispatcherResetRule()

    @get:Rule val compose = createComposeRule()

    @Test
    fun offersExplicitDecisionsForTheDisplayedReplacementIdentity() {
        val conflict = AgeIdentityConflict("bob", "Bob", "11".repeat(32), "22".repeat(32))
        val pending = mutableStateOf(listOf(conflict))
        val decisions = mutableListOf<Pair<AgeIdentityConflict, Boolean>>()
        compose.setContent {
            MotdTheme(dynamicColor = false) {
                SecureChatDialog(
                    networkId = 100,
                    target = "bob",
                    query = true,
                    identityConflicts = pending.value,
                    onIdentityDecision = { identity, trust ->
                        decisions += identity to trust
                        pending.value = emptyList()
                    },
                    onAgeEnabled = {},
                    dismiss = {},
                )
            }
        }

        compose.onNodeWithText("Bob has a different +AGE identity.", substring = true).assertIsDisplayed()
        compose.onNodeWithText("Previous fingerprint", substring = true).assertIsDisplayed()
        compose.onNodeWithText("New fingerprint", substring = true).assertIsDisplayed()
        compose.onNodeWithText("Keep previous identity").performClick()
        compose.runOnIdle {
            assertEquals(listOf(conflict to false), decisions)
            pending.value = listOf(conflict)
        }
        compose.onNodeWithText("Trust verified identity").performClick()
        compose.runOnIdle { assertEquals(listOf(conflict to false, conflict to true), decisions) }
    }
}
