package org.keymorph.app

import javax.xml.parsers.DocumentBuilderFactory
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.w3c.dom.Element

class BackupExclusionTest {
    @Test
    fun manifestAndExtractionRulesExcludeBackup() {
        val manifest = document("src/main/AndroidManifest.xml")
        val application = manifest.getElementsByTagName("application").item(0) as Element
        assertEquals("false", application.getAttribute("android:allowBackup"))
        assertEquals("@xml/backup_rules", application.getAttribute("android:fullBackupContent"))
        assertEquals("@xml/data_extraction_rules", application.getAttribute("android:dataExtractionRules"))
        assertFalse(application.hasAttribute("android:backupAgent"))

        val legacy = excludes(document("src/main/res/xml/backup_rules.xml"))
        assertEquals(STORE_DOMAINS, legacy)

        val extraction = document("src/main/res/xml/data_extraction_rules.xml")
        val cloud = child(extraction.documentElement, "cloud-backup")
        val transfer = child(extraction.documentElement, "device-transfer")
        assertEquals(STORE_DOMAINS, excludes(cloud))
        assertEquals(STORE_DOMAINS, excludes(transfer))
        assertTrue(extraction.getElementsByTagName("include").length == 0)
    }
}

private val STORE_DOMAINS = setOf("file", "database", "sharedpref")

private fun document(relative: String) = DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(moduleFile(relative))

private fun child(parent: Element, name: String): Element {
    val nodes = parent.getElementsByTagName(name)
    assertEquals(1, nodes.length)
    return nodes.item(0) as Element
}

private fun excludes(root: Element): Set<String> {
    val nodes = root.getElementsByTagName("exclude")
    val found = mutableSetOf<String>()
    for (index in 0 until nodes.length) {
        val exclude = nodes.item(index) as Element
        assertEquals(".", exclude.getAttribute("path"))
        found += exclude.getAttribute("domain")
    }
    return found
}

private fun excludes(document: org.w3c.dom.Document): Set<String> = excludes(document.documentElement)
