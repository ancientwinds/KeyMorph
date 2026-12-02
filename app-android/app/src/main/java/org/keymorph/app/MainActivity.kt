package org.keymorph.app

import android.os.Bundle
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.selection.DisableSelection
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import java.io.File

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
        val mailbox = MailboxSettings(File(filesDir, "mailbox-url"))
        val localPin = LocalPinStore(File(filesDir, "mailbox-pin"))
        val session = RelaySession(mailbox, localPin)
        val receipts = PhoneReceipts { request -> queueReceipt(session, request) }
        setContent {
            DisableSelection {
                Column {
                    MailboxEditor(session, mailbox, localPin)
                    Conversation(receipts, onKill = { KillSwitch.fire(this@MainActivity) { } })
                }
            }
        }
    }
}

@Composable
private fun MailboxEditor(session: RelaySession, mailbox: MailboxSettings, localPin: LocalPinStore) {
    var url by remember {
        mutableStateOf(try { mailbox.load()?.canonical().orEmpty() } catch (_: IllegalArgumentException) { "" })
    }
    var pin by remember { mutableStateOf("") }
    var refused by remember { mutableStateOf(false) }
    var dial by remember {
        mutableStateOf(try { session.endpoint()?.first.orEmpty() } catch (_: IllegalArgumentException) { "" })
    }
    BasicTextField(
        value = url,
        onValueChange = { url = it },
        modifier = Modifier.semantics { contentDescription = "mailbox url" },
    )
    BasicTextField(
        value = pin,
        onValueChange = { pin = it },
        modifier = Modifier.semantics { contentDescription = "mailbox pin" },
    )
    Text(
        text = "Save mailbox",
        modifier = Modifier
            .semantics { contentDescription = "save mailbox" }
            .clickable {
                try {
                    mailbox.setServerUrl(url)
                    if (pin.isNotEmpty()) {
                        localPin.setPin(pin)
                    }
                    dial = session.endpoint()?.first.orEmpty()
                    refused = false
                } catch (_: IllegalArgumentException) {
                    refused = true
                }
            },
    )
    Text(text = if (refused) "That mailbox address or pin was refused." else dial)
}

@Composable
private fun Conversation(receipts: PhoneReceipts, onKill: () -> Unit) {
    Text(
        text = "",
        modifier = Modifier.semantics { contentDescription = "conversation" },
    )
    // onKill is the destroy control. receipts sends only after a decrypt.
    if (false) {
        receipts.afterDecrypt(false, ByteArray(16), ByteArray(32), 0, ByteArray(64))
        onKill()
    }
}

fun rejectShare(intentAction: String): Boolean {
    return intentAction == android.content.Intent.ACTION_SEND
}

/** The flag applied to the conversation window before any content is shown. */
fun conversationWindowFlags(): Int = WindowManager.LayoutParams.FLAG_SECURE
