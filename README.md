# KeyMorph

One room, one chaotic state. The cipher is a message-length exclusive-or with a factor-0 clone walk (`κ(S) || κ(E₀(S)) || …`). It is not ChaCha20, AES, or a key-derivation function.

The live step runs only inside `Apply`, after every member has signed the child hash and the frame counter equals the local counter. The step adds each byte of `u64be(n) || plaintext` into agent `j mod 32`, wraps with signed mod 256, and takes one factor-0 evolution. The clone walk does not write the live state. There is no acknowledgement on that path.

`wrap` on levels `-128..=127` is signed mod 256, the low 8 bits as a signed byte. It is not floor division.

## Admission

A plaintext longer than 32 bytes is rejected. So is an all-zero bucket vector, and a plaintext that is a zero-extension of a shorter admitted plaintext. The length-89 cancelling chunk and the 80-byte `0x05` collision still agree under the raw fold. They are not frames.

## What this slice does not claim

H1, H2, and L1 are open. A NIST chart is not Theorem 5. The runs under `keymorph-nist/runs/` record `pass_recorded: false` unless every SP 800-22 test was executed and the suite's own rule passed. A skip fails the record. No historical p-value is stored here.

## Tests

```
cargo test
```

The Java golden state is `keymorph-core/tests/fixtures/km-java-state.bin`. `pad` of that state matches `κ`, and three factor-0 steps match the dumped state. `Stream_Java` is not the pad.

Record a NIST run, without turning a skip into a pass:

```
cargo run -p keymorph-nist
cargo run -p keymorph-analyzer -- keymorph-nist/runs/successor
cargo run -p keymorph-visualizer -- keymorph-nist/runs/successor
```

The analyzer exits non-zero when `pass_recorded` is false.
