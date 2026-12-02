package org.keymorph.app

/** The research screen quotes the stored suite. It does not invent a pass. */
object ResearchScreen {
    fun banner(passRecorded: Boolean): String {
        return if (passRecorded) {
            "The suite did not reject this sample. Theorem 27 applies if H1–H4 hold."
        } else {
            "A NIST pass is not recorded for this run."
        }
    }
}
