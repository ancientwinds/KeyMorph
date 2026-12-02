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

## Development mailbox

The development backend is a local process. It does not use an AWS account, and it does not write a secret. It mints a one-day certificate in a temporary directory, loads it, deletes those files, and prints the SHA-256 pin of that certificate. Carry that pin to the other phone. The client does not fetch the pin from the mailbox.

```
cargo run -p keymorph-relay --bin keymorph-backend -- --bind 127.0.0.1:9443
```

`KEYMORPH_RELAY_BIND` is the same setting when `--bind` is omitted. The default listen address is `127.0.0.1:9443`. `cargo run -p keymorph-relay -- --bind 127.0.0.1:9443` starts the same process. A body is stored only when the declared hash is the SHA-256 of those bytes. A different ciphertext is refused unless the stored frame is a complete certificate, the new frame carries a valid signature from every member of that set, and its parent is that child hash with the counter one greater. The member public keys are inside the child hash. The mailbox id is derived from the in-person public keys, so a fresh key cannot establish that set by writing first. One ciphertext belongs to that member set, and both of its mailboxes share it. The first body in that set is a complete certificate. A trailer-less body or a single signature does not take the slot. Another member set does not occupy it. A same-ciphertext copy that changes the member set is refused inside this set's mailboxes. The same ciphertext bytes may be stored again when the member set is unchanged. `DELETE` is by mailbox id. After a phone decrypts a frame, it sends the signature it already put on that child hash. A failed decrypt sends nothing. The receipt is not the plaintext, the pad, or a hash of either. The frame stays until every current member has a receipt, and that deletion does not move a phone's chain. Bodies are not written to the log. The certificate from this command is a development certificate, not a deployment key.

## Mailbox URL

The phone shells and the Rust client dial a URL stored on the device. There is no built-in client host. The form is `tls://host:port`. An empty string, a missing port, a non-`tls` scheme, a path, a user, or a query is refused, and the previously saved URL stays. The pin is a separate local file, 64 hex characters, typed from the value the operator carried. A pin in the URL is refused.

On Android the files are `mailbox-url` and `mailbox-pin` in the app's private files directory. On iOS they are the same names under Application Support `KeyMorph`, and that directory is excluded from backup. The Rust client uses the same two files through `save_mailbox_url`, `save_local_pin`, and `exchange_saved`.

## Phone stores

The iOS tree is source only. There is no Xcode project here, and the Swift sources were not compiled. The Android tree has a Gradle project. Its JVM unit tests are not a device test. A debug APK is at `app-android/app/build-publish/keymorph-debug.apk`, with its SHA-256 in the file beside it. That file is not a device test.

The intended at-rest layout is an encrypted local store. Share A is 32 bytes in the Secure Enclave or StrongBox, released after the person unlocks the device, `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` on iOS, not synchronizable. Share B is Argon2id over the code: 64 MiB, 3 iterations, parallelism 1, with a 16-byte salt stored beside the ciphertext. The wrapping key is HKDF-SHA-256, salt the conversation id, info `keymorph-wrap-v1`, IKM share A followed by share B. That key wraps the state. It is not the message pad.

Backup exclusion is `allowBackup="false"` plus data-extraction rules on Android, and `isExcludedFromBackup` set before the database is created on iOS. A backup taken before those settings is not erased by a later build.

## What a phone build still needs

A real phone build has to compile `keymorph-ffi` and call it from Swift and Kotlin. The shells already store the mailbox URL and the local pin. They were not run on a device.
