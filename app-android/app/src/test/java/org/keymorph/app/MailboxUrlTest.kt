package org.keymorph.app

import java.io.File
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class MailboxUrlTest {
    @Test
    fun emptyAndInvalidUrlsAreRefused() {
        val refused = listOf(
            "",
            " ",
            "tls://127.0.0.1:9443 ",
            "TLS://127.0.0.1:9443",
            "https://127.0.0.1:9443",
            "127.0.0.1:9443",
            "tls://127.0.0.1",
            "tls://127.0.0.1:",
            "tls://127.0.0.1:0",
            "tls://127.0.0.1:65536",
            "tls://127.0.0.1:09443",
            "tls://127.0.0.1:9443/",
            "tls://127.0.0.1:9443?pin=ab",
            "tls://user@127.0.0.1:9443",
            "tls://127.0.0.1:9443#pin",
            "tls://999.0.0.1:9443",
            "tls://[::1]",
            "tls://",
        )
        for (raw in refused) {
            var failed = false
            try {
                MailboxUrl.parse(raw)
            } catch (_: IllegalArgumentException) {
                failed = true
            }
            assertTrue(raw, failed)
        }
    }

    @Test
    fun aSavedUrlIsWhatThePhoneDials() {
        val dir = File("build/mailbox-url-test").apply { mkdirs() }
        val urls = MailboxSettings(File(dir, "mailbox-url"))
        val pins = LocalPinStore(File(dir, "mailbox-pin"))
        assertNull(urls.load())
        assertNull(RelaySession(urls, pins).endpoint())
        val loopback = MailboxUrl.parse("tls://[::1]:9443")
        assertTrue(loopback.host.contains(':'))
        assertTrue(loopback.socketAddress().endsWith(":9443"))
        val target = urls.setServerUrl("tls://Mailbox.Example:9443")
        assertEquals("tls://mailbox.example:9443", target.canonical())
        assertEquals("mailbox.example:9443", urls.load()!!.socketAddress())
        assertNull(RelaySession(urls, pins).endpoint())
        val pin = "ab".repeat(32)
        pins.setPin(pin)
        val endpoint = RelaySession(urls, pins).endpoint()
        assertEquals("mailbox.example:9443", endpoint!!.first)
        assertArrayEquals(ByteArray(32) { 0xab.toByte() }, endpoint.second)
        val before = File(dir, "mailbox-url").readText()
        assertFalse(before.contains("pin"))
        var kept = false
        try {
            urls.setServerUrl("tls://127.0.0.1:9443?pin=ab")
        } catch (_: IllegalArgumentException) {
            kept = true
        }
        assertTrue(kept)
        assertEquals(before, File(dir, "mailbox-url").readText())
        assertNull(MailboxSettings(File(dir, "missing-url")).load())
        dir.deleteRecursively()
    }

    @Test
    fun theActivityStoresTheUrlOnTheDevice() {
        val source = moduleFile("src/main/java/org/keymorph/app/MainActivity.kt").readText()
        assertTrue(source.contains("MailboxSettings(File(filesDir, \"mailbox-url\"))"))
        assertTrue(source.contains("LocalPinStore(File(filesDir, \"mailbox-pin\"))"))
        assertTrue(source.contains("RelaySession"))
        assertFalse(source.contains("127.0.0.1"))
    }
}
