# What is tested

`cargo test --workspace --offline` is the command that was run on this tree. It passed. It does not compile the phone apps, and it does not repeat the million-bit NIST sample.

## Unit tests

| Crate | What the tests cover | Result of that command |
| --- | --- | --- |
| `keymorph-core` | Pad, wrap, admission, frames, certificates, kill switch, the review cases | 57 passed |
| `keymorph-nist` | The fifteen-procedure harness, the gamma function, a few known bit strings | 13 passed |
| `keymorph-analyzer` | A false record stays false, a missing flag is not a pass, broken JSON is an error | 4 passed |
| `keymorph-visualizer` | The pass sentence and the failure sentence, and the chart still says it is not Theorem 5 | 3 passed |
| `keymorph-relay` | One ciphertext hash per slot, delete by mailbox id, a TLS put/get, a wrong pin fails | 2 passed |
| `keymorph-store` | Product Argon2id constants, a wrong code, a wrong device share, a short code | 3 passed |
| `keymorph-bootstrap` | QR header and state chunks, and a source scan of the phone shells | 3 passed |
| `keymorph-ffi` | Caller buffers for a research pad, a wipe, and a state-chunk round trip | 3 passed |

The kill switch test is `kill_switch_queues_destroy_without_waiting_and_deletes_first` in `keymorph-core`. It checks the order on `Device`: one `0x04` when this device is the holder, relay delete while the mailbox id is still the real one, then the wipe. The QR tests live in `keymorph-bootstrap`.

The store tests do not run the product Argon2id cost. They assert that `Policy::product()` is 64 MiB, 3 iterations, parallelism 1, and they seal with a 32 KiB, 1-iteration policy so the test finishes quickly. A 64 MiB, t=3 open was not executed.

## Integration

`keymorph-relay/tests/catchup.rs` links the core and the relay. Both tests passed in the same `cargo test --workspace` run.

`mailbox_certifies_then_the_offline_peer_catches_up` builds a two-member room, has the holder propose `0x01 hello`, checks that the proposer-only frame does not apply, has the peer co-sign, releases the certificate into the core mailbox, applies it on the holder, and only then lets the peer read the stored blob and apply. The heads and the message rows match.

`two_clients_one_relay_one_message_and_an_offline_catch_up` is the same room and the same message, with the certificate stored through the TLS mailbox on `127.0.0.1`. The peer's counter stays 0 until `GET` returns the same bytes that were `PUT`. No phone is in that path.

## Not run here

There is no Xcode and no Android SDK on this machine. There is no XCTest target and no Espresso or Compose UI test. The SwiftUI and Kotlin sources were not compiled. `shells_keep_capture_cover_and_backup_exclusion` only checks that those source files still contain the capture-cover and backup-exclusion calls. That is not a device test, and it is not a claim that a screenshot, a backup, or a kill-switch tap was exercised on a phone.

The NIST binary's 1000-sequence sample is not part of `cargo test`. How to run it, and what the stored files already say, is `docs/nist.md`.
