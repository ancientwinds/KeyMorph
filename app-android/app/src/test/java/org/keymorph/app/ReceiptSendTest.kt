package org.keymorph.app

import java.io.File
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ReceiptSendTest {
    @Test
    fun aSuccessfulDecryptSendsTheReceiptAndAFailedDecryptDoesNot() {
        val mailbox = ByteArray(16) { 0x11 }
        val slot = ByteArray(32) { 0x22 }
        val signature = ByteArray(64) { (it + 3).toByte() }
        val plain = byteArrayOf(0x01, 'h'.code.toByte(), 'e'.code.toByte(), 'l'.code.toByte(), 'l'.code.toByte(), 'o'.code.toByte())
        val sent = ArrayList<ByteArray>()
        val receipts = PhoneReceipts { sent.add(it.copyOf()) }
        val request = receipts.afterDecrypt(true, mailbox, slot, 1, signature)
        assertEquals(1, sent.size)
        assertArrayEquals(request, sent[0])
        assertEquals(4.toByte(), sent[0][0])
        assertArrayEquals(mailbox, sent[0].copyOfRange(1, 17))
        assertArrayEquals(slot, sent[0].copyOfRange(17, 49))
        assertTrue(sent[0].copyOfRange(49, 81).all { it == 0.toByte() })
        assertEquals(0.toByte(), sent[0][85])
        assertEquals(1.toByte(), sent[0][86])
        assertArrayEquals(signature, sent[0].copyOfRange(87, 151))
        assertFalse(sent[0].asList().windowed(plain.size).any { it == plain.toList() })

        val before = sent.size
        assertNull(receipts.afterDecrypt(false, mailbox, slot, 1, signature))
        assertEquals(before, sent.size)

        val dir = File("build/receipt-send-test").apply { mkdirs() }
        val urls = MailboxSettings(File(dir, "mailbox-url"))
        val pins = LocalPinStore(File(dir, "mailbox-pin"))
        urls.setServerUrl("tls://mailbox.example:9443")
        pins.setPin("ab".repeat(32))
        val session = RelaySession(urls, pins)
        assertTrue(queueReceipt(session, sent[0]))
        assertFalse(queueReceipt(session, plain))
        dir.deleteRecursively()
        assertTrue(moduleFile("src/main/java/org/keymorph/app/MainActivity.kt").readText().contains("PhoneReceipts"))
    }
}
