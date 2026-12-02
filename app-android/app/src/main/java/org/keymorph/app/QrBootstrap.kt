package org.keymorph.app

import android.view.View

/**
 * The camera permission is the scanner only. State chunks are shown as QR
 * while the two people are together. They are not posted to the relay.
 */
object QrBootstrap {
    fun showChunks(host: View, payloads: List<ByteArray>) {
        host.filterTouchesWhenObscured = true
        payloads.forEach { chunk ->
            require(chunk.size <= 200)
        }
    }
}
