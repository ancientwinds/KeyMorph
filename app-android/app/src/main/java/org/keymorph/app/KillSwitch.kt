package org.keymorph.app

import android.content.Context
import android.widget.Toast

object KillSwitch {
    const val SENTENCE =
        "This deletes the conversation on this phone. It asks the other phones to delete it. It does not delete screenshots, photos of the screen, or backups that were already made."

    fun fire(context: Context, deleteMailbox: (ByteArray) -> Unit) {
        Toast.makeText(context, SENTENCE, Toast.LENGTH_LONG).show()
        destroy(deleteMailbox)
    }

    /**
     * One destroy is queued, then the mailbox delete runs while the id is
     * still the real one. The wipe is inside [DeviceBoundStore.deleteMailboxThenWipe].
     */
    fun destroy(deleteMailbox: (ByteArray) -> Unit) {
        DeviceBoundStore.queueDestroy()
        DeviceBoundStore.deleteMailboxThenWipe(deleteMailbox)
    }
}
