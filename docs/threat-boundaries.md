# Threat boundaries

This is the boundary the code enforces. It is not a claim that the open conjectures are proved. The proof writeup, which this file does not copy, is `/cursor/stores/bc-26b36f73-650f-4f5a-ade2-23918b95ad10/docs/keymorph-proof.md`.

The pad hides a message only while the state still hides the next pad. Known plaintext recovers the level bytes used for that message. The next pad is then a separate question. H1, H2, and L1 are open. A passing NIST file does not close them.

Admission rejects a plaintext longer than 32 bytes, an all-zero bucket vector, and a zero-extension of a shorter admitted plaintext. The length-89 cancelling chunk and the 80-byte collision still agree under the raw fold. They are rejected before Apply. That is not a proof that every admitted plaintext has a unique successor.

One ciphertext is released per parent. Two pre-Apply bodies under the same pad would cancel to the two plaintexts. The closure is that the second body is not released. A frame nobody honest signed is not stored as a second ciphertext.

Apply ignores a partial certificate, a non-canonical signature, a wrong counter, and a byte string that is not a frame. A state encoding fed to the frame decoder does not become the live state. One silent member leaves the others on the parent. The repair is a new in-person transfer, not a timer.

The relay stores a body only when the declared hash is the SHA-256 of those bytes. A longer or different body does not replace the stored one. A different ciphertext is refused in any mailbox, including a frame whose parent byte was changed and a body that is only the raw ciphertext, while the stored frame is not a complete member certificate. The member public keys are the trailer on the stored frame, and the same keys are inside the child hash. One later frame is accepted when it carries a valid signature from every member of that set, its parent is that certificate's child hash, and its counter is one greater. One signature, or any proper subset, is refused and is not kept. An unsigned or differently signed body is refused. The mailbox id is derived from those public keys and the member index. A trailer for any other keys does not match that id, and a trailer of one key is refused, so a fresh key cannot establish the member set by writing to an empty mailbox. A copy of the same ciphertext that presents a different member set is refused, so a fresh key cannot open the next counter after the honest trailer is stored. A lied parent, a raw blob, and a second frame at that counter are not that later frame. The same ciphertext bytes may be copied when the member set is unchanged. The relay does not recover a plaintext. TLS authenticates the relay certificate by a pinned SHA-256. A wrong pin fails the handshake. The relay is not the state installer.

The kill switch, when this device is the holder, queues one `0x04` and does not wait for the other signatures. It deletes the mailbox while the id is still known, then wipes the local state, the identity key, the message rows, and the mailbox id. It does not delete screenshots, photos of the screen, or backups that were already made. A non-holder still deletes and wipes, and does not propose `0x04`.

Android `FLAG_SECURE` blanks the system screenshot and the recents thumbnail of that window. It does not stop a camera. iOS cannot stop a screenshot. The shell blanks the conversation after the shot and covers the app switcher. Neither shell offers copy or share of a body. The spoken safety number is eight hex characters, 32 bits, not a 256-bit check.

Lengths and timing are visible. A member who already has the state can read the room. The total pad that can be taken from one state is finite.
