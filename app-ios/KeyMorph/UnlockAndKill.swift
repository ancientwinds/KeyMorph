import Foundation
import LocalAuthentication
import Security

enum DeviceKey {
    /// Share A is created in the Secure Enclave, this device only, and it is
    /// not synchronizable. It is not a synced passkey. The pad is not this key.
    static func ensure() throws {
        let tag = Data("keymorph-share-a".utf8)
        let query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: tag,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            kSecAttrSynchronizable as String: false,
            kSecPrivateKeyAttrs as String: [
                kSecAttrIsPermanent as String: true,
                kSecAttrAccessControl as String: access(),
            ],
        ]
        var error: Unmanaged<CFError>?
        SecKeyCreateRandomKey(query as CFDictionary, &error)
        if let error {
            throw error.takeRetainedValue()
        }
    }

    private static func access() -> SecAccessControl {
        SecAccessControlCreateWithFlags(
            nil,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            [.privateKeyUsage, .userPresence],
            nil
        )!
    }
}

enum KillSwitch {
    static let sentence = "This deletes the conversation on this phone. It asks the other phones to delete it. It does not delete screenshots, photos of the screen, or backups that were already made."

    /// One 0x04 when this phone is the holder. The mailbox id is copied
    /// before it is wiped. The relay delete uses that copy. Other signatures
    /// are not required.
    static func fire(holder: Bool, mailboxId: inout [UInt8], delete: ([UInt8]) -> Void) -> Bool {
        let id = mailboxId
        let queued = holder && id.contains(where: { $0 != 0 })
        delete(id)
        for index in mailboxId.indices {
            mailboxId[index] = 0
        }
        return queued
    }
}

enum ResearchBanner {
    static func text(passRecorded: Bool) -> String {
        if passRecorded {
            return "The suite did not reject this sample. Theorem 27 applies if H1–H4 hold."
        }
        return "A NIST pass is not recorded for this run."
    }
}
