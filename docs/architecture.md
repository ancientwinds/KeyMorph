# Architecture

KeyMorph is one room and one shared state. The message cipher is a pad: clone the state, walk factor 0, and exclusive-or the message with `κ` of each step, truncated to the message length. It is not ChaCha20, AES, or a key-derivation function. `N` is 32. One `κ` block is the low 8 bits of each agent level.

The live step runs only inside Apply, after a full certificate, and only when the frame counter equals the local counter. It folds each byte of the big-endian counter and the raw plaintext into agent `j mod 32`, wraps with signed mod 256, and takes one factor-0 step. The clone walk does not write the live state. An acknowledgement does not step the chain.

```
app-ios / app-android     shells. They do not implement the pad.
keymorph-ffi              C ABI. Secrets cross as caller-owned bytes.
keymorph-core             pad, frames, certificates, Apply, wipe
keymorph-bootstrap        in-person header and state QR chunks
keymorph-store            at-rest wrapper. Not the message cipher.
keymorph-relay            TLS mailbox. One ciphertext.
keymorph-nist             SP 800-22 on pad bytes
keymorph-analyzer         reads result.json
keymorph-visualizer       charts that file
```

A message the holder may send is proposed, co-signed by the other members, and released once for that parent. The relay stores that ciphertext. It reads the ciphertext field, or the whole body when the body is not a frame, and it does not learn the plaintext. A peer who missed the apply reads the blob later and applies the same certificate. A second ciphertext is refused, including a lied parent, a raw body, and another mailbox, unless the stored frame carries the member public keys, those keys are inside the child hash, and the new frame carries a valid signature from every member of that set, with the counter one greater. One member's signature is not enough. The mailbox id is derived from the in-person public keys, so a fresh key cannot establish that set by writing first. One ciphertext belongs to that member set, and both of its mailboxes share it. The first body in that set is a complete certificate. A trailer-less body or a single signature does not take the slot, and repeating the ciphertext does not keep a partial frame. Another member set does not occupy it. A same-ciphertext copy that changes the member set is refused inside this set's mailboxes. The same ciphertext bytes may be copied when the member set is unchanged.

At rest, the state is sealed with a wrapping key. Share A is device-bound. Share B is Argon2id over the code. The message pad is not that key. TLS to the relay is separate from the pad.

The theorems are written at `/cursor/stores/bc-26b36f73-650f-4f5a-ade2-23918b95ad10/docs/keymorph-proof.md`. This repository does not copy that document. H1, H2, and L1 are open. A NIST chart is not a proof of them.
