# Deployment

## Local build

The workspace builds with Rust 1.83. From `/agent/repos/KeyMorph`:

```
cargo test --workspace --offline
cargo run --release -p keymorph-nist
cargo run -p keymorph-analyzer -- keymorph-nist/runs/successor
cargo run -p keymorph-visualizer -- keymorph-nist/runs/successor
```

`cargo test` is the check that was run for this tree. The NIST command is the long sample. It is described in `docs/nist.md`. The dev relay needs the `openssl` command-line tool to mint a one-day localhost certificate. It does not need OpenSSL headers. The TLS stack is rustls.

## Relay

```
KEYMORPH_RELAY_BIND=127.0.0.1:9443 cargo run -p keymorph-relay
```

The process prints the SHA-256 pin of the certificate it just created. Clients must use that pin. The default bind is `127.0.0.1:9443`. A body is stored only when the declared hash is the SHA-256 of those bytes. A different ciphertext is refused unless the stored frame is a complete certificate, the new frame carries a valid signature from every member of that set, and its parent is that child hash with the counter one greater. The member public keys are inside the child hash. The mailbox id is derived from the in-person public keys, so a fresh key cannot establish that set by writing first. One ciphertext belongs to that member set, and both of its mailboxes share it. The first body in that set is a complete certificate. A trailer-less body or a single signature does not take the slot. Another member set does not occupy it. A same-ciphertext copy that changes the member set is refused inside this set's mailboxes. The same ciphertext bytes may be stored again when the member set is unchanged. `DELETE` is by mailbox id. Bodies are not written to the log. The certificate from this command is a development certificate, not a deployment key.

## Phone stores

The iOS and Android trees are source only on this machine. They were not compiled, and there is no Xcode or Android SDK here.

The intended at-rest layout is an encrypted local store. Share A is 32 bytes in the Secure Enclave or StrongBox, released after the person unlocks the device, `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` on iOS, not synchronizable. Share B is Argon2id over the code: 64 MiB, 3 iterations, parallelism 1, with a 16-byte salt stored beside the ciphertext. The wrapping key is HKDF-SHA-256, salt the conversation id, info `keymorph-wrap-v1`, IKM share A followed by share B. That key wraps the state. It is not the message pad.

Backup exclusion is `allowBackup="false"` plus data-extraction rules on Android, and `isExcludedFromBackup` set before the database is created on iOS. A backup taken before those settings is not erased by a later build.

## What a phone build still needs

A real phone build has to compile `keymorph-ffi`, call it from Swift and Kotlin, and point it at a relay address and pin. Those projects are not in this tree yet: there is no Xcode project and no Gradle build. The source that is here is the shell policy (capture cover, backup exclusion, unlock, kill switch) and the Rust crates those shells are meant to call.
