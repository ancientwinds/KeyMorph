import Darwin
import Foundation

enum MailboxUrlError: Error {
    case refused
}

/// The mailbox address is a URL this phone stores. An empty or invalid URL
/// is refused. The TLS pin is a different file the operator carries in
/// person. Nothing here reads a pin from the mailbox.
struct MailboxTarget: Equatable {
    let host: String
    let port: UInt16

    var socketAddress: String {
        host.contains(":") ? "[\(host)]:\(port)" : "\(host):\(port)"
    }

    var canonical: String {
        "tls://\(socketAddress)"
    }
}

enum MailboxUrl {
    static func parse(_ raw: String) throws -> MailboxTarget {
        if raw.isEmpty || raw.contains(where: \.isWhitespace) || !raw.hasPrefix("tls://") {
            throw MailboxUrlError.refused
        }
        let rest = String(raw.dropFirst("tls://".count))
        if rest.contains("/") || rest.contains("?") || rest.contains("#") || rest.contains("@") || rest.contains("\\") {
            throw MailboxUrlError.refused
        }
        let hostRaw: String
        let portRaw: String
        if rest.hasPrefix("[") {
            guard let end = rest.range(of: "]:") else {
                throw MailboxUrlError.refused
            }
            hostRaw = String(rest[rest.index(after: rest.startIndex)..<end.lowerBound])
            portRaw = String(rest[end.upperBound...])
            if hostRaw.isEmpty || portRaw.isEmpty {
                throw MailboxUrlError.refused
            }
        } else {
            guard let colon = rest.lastIndex(of: ":"), colon != rest.startIndex, colon != rest.index(before: rest.endIndex) else {
                throw MailboxUrlError.refused
            }
            hostRaw = String(rest[..<colon])
            portRaw = String(rest[rest.index(after: colon)...])
            if hostRaw.contains(":") {
                throw MailboxUrlError.refused
            }
        }
        guard let port = UInt16(portRaw), port != 0, String(port) == portRaw else {
            throw MailboxUrlError.refused
        }
        return MailboxTarget(host: try normalizeHost(hostRaw), port: port)
    }
}

struct MailboxSettings {
    let file: URL

    func setServerUrl(_ raw: String) throws -> MailboxTarget {
        let target = try MailboxUrl.parse(raw)
        try Data((target.canonical + "\n").utf8).write(to: file, options: .atomic)
        return target
    }

    func load() throws -> MailboxTarget? {
        guard FileManager.default.fileExists(atPath: file.path) else {
            return nil
        }
        let text = try String(contentsOf: file, encoding: .utf8)
        guard text.hasSuffix("\n") else {
            throw MailboxUrlError.refused
        }
        let line = String(text.dropLast())
        if line.isEmpty || line.contains("\n") {
            throw MailboxUrlError.refused
        }
        return try MailboxUrl.parse(line)
    }
}

struct LocalPinStore {
    let file: URL

    func setPin(_ hex: String) throws {
        _ = try parsePin(hex)
        try Data((hex.lowercased() + "\n").utf8).write(to: file, options: .atomic)
    }

    func load() throws -> Data? {
        guard FileManager.default.fileExists(atPath: file.path) else {
            return nil
        }
        let text = try String(contentsOf: file, encoding: .utf8)
        guard text.hasSuffix("\n") else {
            throw MailboxUrlError.refused
        }
        return try parsePin(String(text.dropLast()))
    }
}

/// The address and the pin both come from files on this phone. There is no
/// built-in host, and the pin is not requested from the mailbox.
enum RelaySession {
    static func endpoint(mailbox: MailboxSettings, pin: LocalPinStore) throws -> (String, Data)? {
        guard let target = try mailbox.load(), let pin = try pin.load() else {
            return nil
        }
        return (target.socketAddress, pin)
    }
}

enum MailboxFiles {
    static func directory() -> URL {
        let base = try! FileManager.default.url(
            for: .applicationSupportDirectory,
            in: .userDomainMask,
            appropriateFor: nil,
            create: true
        )
        let dir = base.appendingPathComponent("KeyMorph", isDirectory: true)
        try! FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        try? BackupExclusion.excludeStoreDirectory(dir)
        return dir
    }

    static func mailbox(in directory: URL) -> MailboxSettings {
        MailboxSettings(file: directory.appendingPathComponent("mailbox-url"))
    }

    static func pin(in directory: URL) -> LocalPinStore {
        LocalPinStore(file: directory.appendingPathComponent("mailbox-pin"))
    }
}

private func normalizeHost(_ host: String) throws -> String {
    if host.isEmpty {
        throw MailboxUrlError.refused
    }
    if host.contains(":") {
        var address = in6_addr()
        guard host.withCString({ inet_pton(AF_INET6, $0, &address) }) == 1 else {
            throw MailboxUrlError.refused
        }
        var buffer = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        guard inet_ntop(AF_INET6, &address, &buffer, socklen_t(INET6_ADDRSTRLEN)) != nil else {
            throw MailboxUrlError.refused
        }
        return String(cString: buffer)
    }
    let dotted = host.split(separator: ".", omittingEmptySubsequences: false)
    if host.contains(".") && dotted.allSatisfy({ !$0.isEmpty && $0.allSatisfy(\.isNumber) }) {
        var address = in_addr()
        guard host.withCString({ inet_pton(AF_INET, $0, &address) }) == 1 else {
            throw MailboxUrlError.refused
        }
        var buffer = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
        guard inet_ntop(AF_INET, &address, &buffer, socklen_t(INET_ADDRSTRLEN)) != nil else {
            throw MailboxUrlError.refused
        }
        let canonical = String(cString: buffer)
        if canonical != host {
            throw MailboxUrlError.refused
        }
        return canonical
    }
    let lower = host.lowercased()
    if lower.count > 253 {
        throw MailboxUrlError.refused
    }
    for label in lower.split(separator: ".", omittingEmptySubsequences: false) {
        let bytes = Array(label.utf8)
        if bytes.isEmpty || bytes.count > 63 {
            throw MailboxUrlError.refused
        }
        let first = bytes[0]
        let last = bytes[bytes.count - 1]
        let alpha: (UInt8) -> Bool = { ($0 >= 48 && $0 <= 57) || ($0 >= 65 && $0 <= 90) || ($0 >= 97 && $0 <= 122) }
        if !alpha(first) || !alpha(last) || bytes.contains(where: { !alpha($0) && $0 != 45 }) {
            throw MailboxUrlError.refused
        }
    }
    return lower
}

private func parsePin(_ hex: String) throws -> Data {
    let digits = hex.lowercased()
    guard digits.count == 64, digits.allSatisfy({ $0.isHexDigit }) else {
        throw MailboxUrlError.refused
    }
    var out = Data()
    out.reserveCapacity(32)
    var index = digits.startIndex
    while index < digits.endIndex {
        let next = digits.index(index, offsetBy: 2)
        guard let byte = UInt8(digits[index..<next], radix: 16) else {
            throw MailboxUrlError.refused
        }
        out.append(byte)
        index = next
    }
    return out
}
