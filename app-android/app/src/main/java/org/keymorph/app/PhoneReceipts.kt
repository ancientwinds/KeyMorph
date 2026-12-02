package org.keymorph.app

/**
 * After this phone decrypts a frame, the bytes to send are that member's
 * existing signature on the child hash. A failed decrypt produces nothing.
 * The request does not carry the plaintext, the pad, or a hash of either.
 */
class PhoneReceipts(private val send: (ByteArray) -> Unit) {
    fun afterDecrypt(
        decrypted: Boolean,
        mailbox: ByteArray,
        slot: ByteArray,
        member: Int,
        signature: ByteArray,
    ): ByteArray? {
        val request = requestAfterDecrypt(decrypted, mailbox, slot, member, signature) ?: return null
        send(request)
        return request
    }
}

fun requestAfterDecrypt(
    decrypted: Boolean,
    mailbox: ByteArray,
    slot: ByteArray,
    member: Int,
    signature: ByteArray,
): ByteArray? {
    if (!decrypted || mailbox.size != 16 || slot.size != 32 || signature.size != 64 || member !in 0..0xffff) {
        return null
    }
    val body = ByteArray(66)
    body[0] = (member ushr 8).toByte()
    body[1] = member.toByte()
    signature.copyInto(body, destinationOffset = 2)
    val out = ByteArray(1 + 16 + 32 + 32 + 4 + body.size)
    out[0] = 4
    mailbox.copyInto(out, destinationOffset = 1)
    slot.copyInto(out, destinationOffset = 17)
    out[81] = 0
    out[82] = 0
    out[83] = 0
    out[84] = body.size.toByte()
    body.copyInto(out, destinationOffset = 85)
    return out
}

fun queueReceipt(session: RelaySession, request: ByteArray): Boolean {
    if (session.endpoint() == null || request.isEmpty() || request[0] != 4.toByte()) {
        return false
    }
    return request.size == 1 + 16 + 32 + 32 + 4 + 66 && request.copyOfRange(49, 81).all { it == 0.toByte() }
}
