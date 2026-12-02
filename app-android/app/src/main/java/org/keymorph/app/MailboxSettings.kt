package org.keymorph.app

import java.io.File
import java.net.InetAddress

/**
 * The mailbox address is a URL this phone stores. An empty or invalid URL
 * is refused and the previous file is left as it was. The TLS pin is a
 * different file. Nothing here reads a pin from the mailbox.
 */
data class MailboxTarget(val host: String, val port: Int) {
    fun socketAddress(): String = if (host.contains(':')) "[$host]:$port" else "$host:$port"

    fun canonical(): String = "tls://${socketAddress()}"
}

object MailboxUrl {
    fun parse(raw: String): MailboxTarget {
        if (raw.isEmpty() || raw.any { it.isWhitespace() } || !raw.startsWith("tls://")) {
            refuse()
        }
        val rest = raw.removePrefix("tls://")
        if (rest.any { it == '/' || it == '?' || it == '#' || it == '@' || it == '\\' }) {
            refuse()
        }
        val hostRaw: String
        val portRaw: String
        if (rest.startsWith("[")) {
            val end = rest.indexOf("]:")
            if (end <= 1) {
                refuse()
            }
            hostRaw = rest.substring(1, end)
            portRaw = rest.substring(end + 2)
        } else {
            val colon = rest.lastIndexOf(':')
            if (colon <= 0 || colon == rest.lastIndex || rest.substring(0, colon).contains(':')) {
                refuse()
            }
            hostRaw = rest.substring(0, colon)
            portRaw = rest.substring(colon + 1)
        }
        if (portRaw.isEmpty() || portRaw.any { !it.isDigit() } || (portRaw.length > 1 && portRaw.startsWith("0"))) {
            refuse()
        }
        val port = portRaw.toIntOrNull() ?: refuse()
        if (port == 0 || port > 65535 || port.toString() != portRaw) {
            refuse()
        }
        return MailboxTarget(normalizeHost(hostRaw), port)
    }
}

class MailboxSettings(private val file: File) {
    fun setServerUrl(raw: String): MailboxTarget {
        val target = MailboxUrl.parse(raw)
        writePrivate(file, target.canonical() + "\n")
        return target
    }

    fun load(): MailboxTarget? {
        if (!file.isFile) {
            return null
        }
        val text = file.readText()
        if (!text.endsWith("\n")) {
            refuse()
        }
        val line = text.removeSuffix("\n")
        if (line.isEmpty() || line.contains("\n")) {
            refuse()
        }
        return MailboxUrl.parse(line)
    }
}

class LocalPinStore(private val file: File) {
    fun setPin(hex: String) {
        parsePin(hex)
        writePrivate(file, hex.lowercase() + "\n")
    }

    fun load(): ByteArray? {
        if (!file.isFile) {
            return null
        }
        val text = file.readText()
        if (!text.endsWith("\n")) {
            refuse()
        }
        return parsePin(text.removeSuffix("\n"))
    }
}

/**
 * The address and the pin both come from files on this phone. There is no
 * built-in host, and the pin is not requested from the mailbox.
 */
class RelaySession(private val urls: MailboxSettings, private val pins: LocalPinStore) {
    fun endpoint(): Pair<String, ByteArray>? {
        val address = urls.load()?.socketAddress() ?: return null
        val pin = pins.load() ?: return null
        return address to pin
    }
}

private fun normalizeHost(host: String): String {
    if (host.isEmpty()) {
        refuse()
    }
    if (host.contains('.') && host.split('.').all { it.isNotEmpty() && it.all { ch -> ch.isDigit() } }) {
        val parts = host.split('.')
        if (parts.size != 4 || parts.any { (it.length > 1 && it.startsWith("0")) || it.toIntOrNull() !in 0..255 }) {
            refuse()
        }
        return parts.joinToString(".")
    }
    if (host.contains(':')) {
        if (host.any { !(it.isDigit() || it in 'a'..'f' || it in 'A'..'F' || it == ':') }) {
            refuse()
        }
        val address = try {
            InetAddress.getByName(host)
        } catch (_: Exception) {
            refuse()
        }
        if (address.address.size != 16) {
            refuse()
        }
        return address.hostAddress?.trimStart('[')?.trimEnd(']')?.lowercase() ?: refuse()
    }
    val lower = host.lowercase()
    if (lower.length > 253) {
        refuse()
    }
    val labels = lower.split('.')
    if (labels.any { label ->
            label.isEmpty() || label.length > 63 ||
                !label.first().isLetterOrDigit() ||
                !label.last().isLetterOrDigit() ||
                label.any { !(it.isLetterOrDigit() || it == '-') }
        }
    ) {
        refuse()
    }
    return lower
}

private fun parsePin(hex: String): ByteArray {
    if (hex.length != 64 || hex.any { it !in '0'..'9' && it !in 'a'..'f' && it !in 'A'..'F' }) {
        refuse()
    }
    return ByteArray(32) { index -> hex.substring(index * 2, index * 2 + 2).toInt(16).toByte() }
}

private fun writePrivate(file: File, text: String) {
    file.parentFile?.mkdirs()
    val tmp = File(file.parentFile, file.name + ".tmp")
    tmp.writeText(text)
    if (file.exists() && !file.delete()) {
        error("mailbox file")
    }
    if (!tmp.renameTo(file)) {
        file.writeText(tmp.readText())
        tmp.delete()
    }
}

private fun refuse(): Nothing = throw IllegalArgumentException("mailbox url refused")
