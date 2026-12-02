package org.keymorph.app

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

class KillSwitchOrderTest {
    @Before
    fun resetStore() {
        DeviceBoundStore.bind(ByteArray(16), false)
        DeviceBoundStore.deleteMailboxThenWipe { }
    }

    @Test
    fun deleteIsAddressedBeforeTheMailboxIdIsWiped() {
        val id = ByteArray(16) { index -> (index + 1).toByte() }
        val bound = id.copyOf()
        DeviceBoundStore.bind(id, isHolder = true)
        id[0] = 0
        assertTrue(DeviceBoundStore.queueDestroy())

        var duringDelete = false
        var received: ByteArray? = null
        KillSwitch.destroy { copy ->
            duringDelete = DeviceBoundStore.queueDestroy()
            received = copy
            assertArrayEquals(bound, copy)
        }

        assertTrue(duringDelete)
        assertFalse(DeviceBoundStore.queueDestroy())
        assertTrue(received!!.all { it == 0.toByte() })
        assertEqualsSentence()
    }

    @Test
    fun aNonHolderStillDeletesBeforeTheWipe() {
        val id = ByteArray(16) { 0x41 }
        DeviceBoundStore.bind(id, isHolder = false)
        assertFalse(DeviceBoundStore.queueDestroy())
        var called = false
        KillSwitch.destroy { copy ->
            called = true
            assertArrayEquals(id, copy)
            assertFalse(DeviceBoundStore.queueDestroy())
        }
        assertTrue(called)
        assertFalse(DeviceBoundStore.queueDestroy())
    }

    @Test
    fun anEmptyMailboxDoesNotQueueDestroy() {
        DeviceBoundStore.bind(ByteArray(16), isHolder = true)
        assertFalse(DeviceBoundStore.queueDestroy())
    }

    private fun assertEqualsSentence() {
        org.junit.Assert.assertEquals(
            "This deletes the conversation on this phone. It asks the other phones to delete it. It does not delete screenshots, photos of the screen, or backups that were already made.",
            KillSwitch.SENTENCE,
        )
    }
}
