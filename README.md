# KeyMorph

One room, one chaotic state. The cipher is a message-length exclusive-or with a factor-0 clone walk (`κ(S) || κ(E₀(S)) || …`). It is not ChaCha20, AES, or a key-derivation function.

The live step runs only inside `Apply`, after every member has signed the child hash and the frame counter equals the local counter. The step adds each byte of `u64be(n) || plaintext` into agent `j mod 32`, wraps with signed mod 256, and takes one factor-0 evolution. The clone walk does not write the live state. There is no acknowledgement on that path.

`wrap` on levels `-128..=127` is signed mod 256, the low 8 bits as a signed byte. It is not floor division.

## Admission

A plaintext longer than 32 bytes is rejected. So is an all-zero bucket vector, and a plaintext that is a zero-extension of a shorter admitted plaintext. The length-89 cancelling chunk and the 80-byte `0x05` collision still agree under the raw fold. They are not frames.

## What a chart can say

H1, H2, and L1 are open. A NIST chart is not Theorem 5. `keymorph-nist` runs all fifteen SP 800-22 procedures. `pass_recorded` is true only when every partition meets the suite's proportion and uniformity rule at significance 0.01. A skip fails the record. The stored file is the record. No historical p-value is typed in.

The phone shells are SwiftUI and Kotlin. They were not compiled on this machine: there is no Xcode or Android SDK here. The message cipher in those shells is still the pad. At rest, the store uses Argon2id (64 MiB, t=3, p=1) and HKDF-SHA-256. That wrapping key is not the pad. The relay stores one opaque blob per slot and deletes by mailbox id. The C ABI takes caller-owned buffers.

In this tree, `keymorph-nist/runs/successor/result.json` is the sixth draw and `pass_recorded` is true. `keymorph-nist/runs/fixture-2015/result.json` executed the same fifteen procedures on the Java `Random(1)` state and `pass_recorded` is false: one template partition is at proportion 0.9790. The analyzer exits 0 only for the successor directory.

## Docs

`docs/architecture.md`, `docs/deployment.md`, `docs/threat-boundaries.md`, `docs/nist.md`, and `docs/testing.md`. The proof is not copied into this repository.

## Tests

What exists, what passed, and what was not run is `docs/testing.md`.

```
cargo test --workspace
```

The Java golden state is `keymorph-core/tests/fixtures/km-java-state.bin`. `pad` of that state matches `κ`, and three factor-0 steps match the dumped state. `Stream_Java` is not the pad.

Record a NIST run, without turning a skip into a pass:

```
cargo run -p keymorph-nist
cargo run -p keymorph-analyzer -- keymorph-nist/runs/successor
cargo run -p keymorph-visualizer -- keymorph-nist/runs/successor
```

The analyzer exits non-zero when `pass_recorded` is false.
