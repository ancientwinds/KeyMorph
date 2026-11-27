//! Spoken safety check. Eight hex characters. This is a 32-bit comparison.
//! It is not a collision-resistant authenticator. Mailbox identifiers are
//! inside the preimage. A mismatch means the inputs differ.

use sha2::{Digest, Sha256};

use crate::map::{canonical_state_bytes, State};

pub fn safety_preimage(
    version: u8,
    conv: &[u8; 16],
    holder_index: u16,
    member_pubs: &[[u8; 32]],
    mailbox_ids: &[[u8; 16]],
    state: &State,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"keymorph-safety-v1");
    hasher.update([version]);
    hasher.update(conv);
    hasher.update(holder_index.to_be_bytes());
    for pub_key in member_pubs {
        hasher.update(pub_key);
    }
    for mailbox in mailbox_ids {
        hasher.update(mailbox);
    }
    let state_hash = Sha256::digest(canonical_state_bytes(state));
    hasher.update(state_hash);
    let dig = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&dig);
    out
}

/// Eight hex characters, shown as two groups of four. A shorter compared
/// prefix would fail `safety_number_is_32_bits`.
pub fn safety_number(
    version: u8,
    conv: &[u8; 16],
    holder_index: u16,
    member_pubs: &[[u8; 32]],
    mailbox_ids: &[[u8; 16]],
    state: &State,
) -> String {
    let dig = safety_preimage(version, conv, holder_index, member_pubs, mailbox_ids, state);
    let hex = format!("{:02x}{:02x}{:02x}{:02x}", dig[0], dig[1], dig[2], dig[3]);
    format!("{} {}", &hex[..4], &hex[4..])
}
