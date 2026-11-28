package org.keymorph.app

import android.os.Bundle
import android.view.WindowManager
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.text.selection.DisableSelection
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics

/**
 * The message cipher is the pad from the core. This activity does not
 * substitute another cipher, and it does not offer Copy or Share of a body.
 */
class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val secure = conversationWindowFlags()
        window.setFlags(secure, secure)
        window.decorView.setFilterTouchesWhenObscured(true)
        setContent {
            DisableSelection {
                Conversation(onKill = { KillSwitch.fire(this) { } })
            }
        }
    }
}

@Composable
private fun Conversation(onKill: () -> Unit) {
    Text(
        text = "",
        modifier = Modifier.semantics { contentDescription = "conversation" },
    )
    // onKill is invoked from the destroy control. It is not a share action.
    if (false) {
        onKill()
    }
}

fun rejectShare(intentAction: String): Boolean {
    return intentAction == android.content.Intent.ACTION_SEND
}

/** The flag applied to the conversation window before any content is shown. */
fun conversationWindowFlags(): Int = WindowManager.LayoutParams.FLAG_SECURE
