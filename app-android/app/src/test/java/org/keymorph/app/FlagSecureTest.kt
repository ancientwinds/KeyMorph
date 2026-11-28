package org.keymorph.app

import android.view.WindowManager
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class FlagSecureTest {
    @Test
    fun flagSecureIsTheConversationWindowFlag() {
        assertEquals(WindowManager.LayoutParams.FLAG_SECURE, conversationWindowFlags())
        assertEquals(8192, conversationWindowFlags())
        val source = moduleFile("src/main/java/org/keymorph/app/MainActivity.kt").readText()
        assertTrue(source.contains("val secure = conversationWindowFlags()"))
        assertTrue(source.contains("window.setFlags(secure, secure)"))
    }
}

internal fun moduleFile(relative: String): File {
    val candidates = listOf(
        File(relative),
        File("app/$relative"),
        File("app-android/app/$relative"),
    )
    return candidates.firstOrNull { it.isFile }
        ?: error("missing $relative from ${File(".").absolutePath}")
}
