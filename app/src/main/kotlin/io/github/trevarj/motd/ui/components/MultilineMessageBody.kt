package io.github.trevarj.motd.ui.components

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import io.github.trevarj.motd.R

internal fun String.hasMultipleMessageLines(): Boolean = '\n' in this && '\n' in trim()

@Composable
internal fun MessageBodyText(
    text: AnnotatedString,
    color: Color,
    linkColor: Color,
    modifier: Modifier = Modifier,
    onLinkLongPress: (() -> Unit)? = null,
    onSenderLongClick: (() -> Unit)? = null,
    onMentionLongClick: ((String) -> Unit)? = null,
) {
    val style = MaterialTheme.typography.bodyLarge
    val concealment = LocalFoolBodyConcealment.current
    val interactiveBlock = text.text.hasMultipleMessageLines() && LocalMessageSelection.current == null && !concealment.concealed
    if (!interactiveBlock) {
        FoolBodyText(
            text = text,
            color = color,
            style = style,
            modifier = modifier,
            concealment = concealment,
            onLinkLongPress = onLinkLongPress,
            onSenderLongClick = onSenderLongClick,
            onMentionLongClick = onMentionLongClick,
        )
        return
    }

    var showAsText by rememberSaveable(text.text) { mutableStateOf(false) }
    val leftToRight = LocalLayoutDirection.current == LayoutDirection.Ltr
    Column(modifier) {
        Text(
            text = stringResource(if (showAsText) R.string.chat_show_as_block else R.string.chat_show_as_text),
            style = MaterialTheme.typography.labelMedium,
            color = linkColor,
            modifier =
                Modifier
                    .align(Alignment.End)
                    .clickable(role = Role.Button) { showAsText = !showAsText }
                    .padding(horizontal = 4.dp, vertical = 6.dp),
        )
        val blockModifier =
            if (showAsText) {
                Modifier
            } else {
                Modifier
                    .drawBehind {
                        val width = 2.dp.toPx()
                        val railX = if (leftToRight) width / 2 else size.width - width / 2
                        val railColor = color.copy(alpha = color.alpha * 0.55f)
                        val bottom = size.height - width / 2
                        val foot = if (leftToRight) 7.dp.toPx() else -7.dp.toPx()
                        drawLine(railColor, Offset(railX, 0f), Offset(railX, bottom), width)
                        drawLine(railColor, Offset(railX, bottom), Offset(railX + foot, bottom), width)
                    }.padding(start = 10.dp, bottom = 2.dp)
            }
        FoolBodyText(
            text = text,
            color = color,
            style = if (showAsText) style else style.copy(fontFamily = FontFamily.Monospace),
            modifier = blockModifier,
            concealment = concealment,
            onLinkLongPress = onLinkLongPress,
            onSenderLongClick = onSenderLongClick,
            onMentionLongClick = onMentionLongClick,
        )
    }
}
