//! Length-bounded frames. Integers are big-endian.
//!
//! The child hash covers the version byte, the member public keys in index
//! order, and the canonical signature order (member indices `0 .. |M|-1` as
//! big-endian `u16`). Signature bytes are not in the hash. A relay that flips
//! the version, swaps the member set, or permutes the signature list cannot
//! produce a second child: the flipped version no longer verifies, and a
//! permutation sorts back to the same order.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};

use crate::skew::MAX_PLAINTEXT;
use crate::Error;

pub const VERSION: u8 = 1;
pub const HEADER_LEN: usize = 61;
pub const SIG_LEN: usize = 66;
pub const MAX_MEMBERS: usize = 64;

#[derive(Clone, PartialEq, Eq)]
pub struct MemberSig {
    pub index: u16,
    pub signature: [u8; 64],
}

#[derive(Clone, PartialEq, Eq)]
pub struct Frame {
    pub version: u8,
    pub conv: [u8; 16],
    pub parent: [u8; 32],
    pub counter: u64,
    pub ciphertext: Vec<u8>,
    pub signatures: Vec<MemberSig>,
}

impl std::fmt::Debug for Frame {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Frame(version={}, counter={}, body={}, sigs={})",
            self.version,
            self.counter,
            self.ciphertext.len(),
            self.signatures.len()
        )
    }
}

pub fn child_hash(
    version: u8,
    conv: &[u8; 16],
    parent: &[u8; 32],
    counter: u64,
    ciphertext: &[u8],
    member_pubs: &[[u8; 32]],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"keymorph-child-v1");
    hasher.update([version]);
    hasher.update(conv);
    hasher.update(parent);
    hasher.update(counter.to_be_bytes());
    hasher.update(ciphertext);
    for (index, key) in member_pubs.iter().enumerate() {
        hasher.update((index as u16).to_be_bytes());
        hasher.update(key);
    }
    let dig = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&dig);
    out
}

pub fn sign_hash(key: &SigningKey, hash: &[u8; 32]) -> [u8; 64] {
    let sig = key.sign(hash);
    sig.to_bytes()
}

pub fn verify_strict_bytes(key: &VerifyingKey, hash: &[u8; 32], sig: &[u8; 64]) -> bool {
    let Ok(parsed) = Signature::from_slice(sig) else {
        return false;
    };
    key.verify_strict(hash, &parsed).is_ok()
}

impl Frame {
    pub fn child_hash(&self, member_pubs: &[[u8; 32]]) -> [u8; 32] {
        child_hash(
            self.version,
            &self.conv,
            &self.parent,
            self.counter,
            &self.ciphertext,
            member_pubs,
        )
    }

    pub fn sorted_signatures(&self) -> Vec<MemberSig> {
        let mut sigs = self.signatures.clone();
        sigs.sort_by_key(|sig| sig.index);
        sigs
    }

    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        if self.ciphertext.len() > MAX_PLAINTEXT {
            return Err(Error::TooLong);
        }
        let body_len = u32::try_from(self.ciphertext.len()).map_err(|_| Error::TooLong)?;
        let mut sigs = self.sorted_signatures();
        if sigs.len() > MAX_MEMBERS {
            return Err(Error::BadFrame);
        }
        // Encode in canonical index order so a retry is byte-identical.
        sigs.sort_by_key(|sig| sig.index);
        let sig_count = u16::try_from(sigs.len()).map_err(|_| Error::BadFrame)?;
        let mut out = Vec::with_capacity(HEADER_LEN + self.ciphertext.len() + 2 + sigs.len() * SIG_LEN);
        out.push(self.version);
        out.extend_from_slice(&self.conv);
        out.extend_from_slice(&self.parent);
        out.extend_from_slice(&self.counter.to_be_bytes());
        out.extend_from_slice(&body_len.to_be_bytes());
        out.extend_from_slice(&self.ciphertext);
        out.extend_from_slice(&sig_count.to_be_bytes());
        for sig in &sigs {
            out.extend_from_slice(&sig.index.to_be_bytes());
            out.extend_from_slice(&sig.signature);
        }
        Ok(out)
    }
}

pub fn decode(bytes: &[u8], member_count: usize) -> Result<Frame, Error> {
    if member_count == 0 || member_count > MAX_MEMBERS {
        return Err(Error::EmptyMembers);
    }
    if bytes.len() < HEADER_LEN + 2 {
        return Err(Error::BadFrame);
    }
    let version = bytes[0];
    let mut conv = [0u8; 16];
    conv.copy_from_slice(&bytes[1..17]);
    let mut parent = [0u8; 32];
    parent.copy_from_slice(&bytes[17..49]);
    let mut counter_bytes = [0u8; 8];
    counter_bytes.copy_from_slice(&bytes[49..57]);
    let counter = u64::from_be_bytes(counter_bytes);
    let mut len_bytes = [0u8; 4];
    len_bytes.copy_from_slice(&bytes[57..61]);
    let body_len = u32::from_be_bytes(len_bytes);
    if body_len as usize > MAX_PLAINTEXT {
        return Err(Error::TooLong);
    }
    let body_len = body_len as usize;
    let sig_at = HEADER_LEN.checked_add(body_len).ok_or(Error::BadFrame)?;
    if bytes.len() < sig_at + 2 {
        return Err(Error::BadFrame);
    }
    let ciphertext = bytes[HEADER_LEN..sig_at].to_vec();
    let sig_count = u16::from_be_bytes([bytes[sig_at], bytes[sig_at + 1]]) as usize;
    if sig_count == 0 || sig_count > member_count {
        return Err(Error::BadFrame);
    }
    let sig_bytes = sig_count.checked_mul(SIG_LEN).ok_or(Error::BadFrame)?;
    let rest = bytes.get(sig_at + 2..).ok_or(Error::BadFrame)?;
    if rest.len() < sig_bytes {
        return Err(Error::BadFrame);
    }
    let (sig_rest, trailer) = rest.split_at(sig_bytes);
    if !trailer.is_empty() && member_pubs_trailer(trailer).is_none() {
        return Err(Error::BadFrame);
    }
    let mut signatures = Vec::with_capacity(sig_count);
    for chunk in sig_rest.chunks(SIG_LEN) {
        let index = u16::from_be_bytes([chunk[0], chunk[1]]);
        let mut signature = [0u8; 64];
        signature.copy_from_slice(&chunk[2..66]);
        signatures.push(MemberSig { index, signature });
    }
    Ok(Frame {
        version,
        conv,
        parent,
        counter,
        ciphertext,
        signatures,
    })
}

/// Full certificate: after sorting, indices are exactly `0 .. |M|-1` and every
/// signature verifies strictly over the child hash. Anything else is not a
/// certificate. `sig_count == |M|` alone is not enough.
pub fn certificate_complete(frame: &Frame, members: &[VerifyingKey]) -> bool {
    if frame.version != VERSION {
        return false;
    }
    if members.is_empty() || members.len() > MAX_MEMBERS {
        return false;
    }
    let sigs = frame.sorted_signatures();
    if sigs.len() != members.len() {
        return false;
    }
    let pubs: Vec<[u8; 32]> = members.iter().map(VerifyingKey::to_bytes).collect();
    let hash = frame.child_hash(&pubs);
    for (expected, sig) in sigs.iter().enumerate() {
        if usize::from(sig.index) != expected {
            return false;
        }
        let Some(key) = members.get(expected) else {
            return false;
        };
        if !verify_strict_bytes(key, &hash, &sig.signature) {
            return false;
        }
    }
    true
}

/// Every carried signature verifies under `pubs`, which is the member set
/// inside the child hash. A complete certificate is stricter: it needs one
/// signature from every index.
pub fn signatures_match_pubs(frame: &Frame, pubs: &[[u8; 32]]) -> bool {
    if pubs.is_empty() || pubs.len() > MAX_MEMBERS || frame.signatures.is_empty() {
        return false;
    }
    let hash = frame.child_hash(pubs);
    let mut seen = [false; MAX_MEMBERS];
    for sig in &frame.signatures {
        let index = usize::from(sig.index);
        if index >= pubs.len() || seen[index] {
            return false;
        }
        seen[index] = true;
        let Ok(key) = VerifyingKey::from_bytes(&pubs[index]) else {
            return false;
        };
        if !verify_strict_bytes(&key, &hash, &sig.signature) {
            return false;
        }
    }
    true
}

/// Mailbox id for one member of an in-person room. It is the first 16 bytes
/// of SHA-256 over the member index and the public keys in order. The relay
/// checks a trailer against this id. It is not a new secret and it is not
/// plaintext.
pub fn mailbox_for(member_pubs: &[[u8; 32]], index: u16) -> [u8; 16] {
    let mut hasher = Sha256::new();
    hasher.update(b"keymorph-mailbox-v1");
    hasher.update(index.to_be_bytes());
    let count = u16::try_from(member_pubs.len()).unwrap_or(u16::MAX);
    hasher.update(count.to_be_bytes());
    for (position, key) in member_pubs.iter().enumerate() {
        hasher.update((position as u16).to_be_bytes());
        hasher.update(key);
    }
    let dig = hasher.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&dig[..16]);
    out
}

/// Member public keys carried after the signatures. The same keys are inside
/// the child hash. They are not a secret and not plaintext. An empty trailer
/// is no keys.
pub fn member_pubs_in(bytes: &[u8]) -> Vec<[u8; 32]> {
    let Ok(prefix) = signature_prefix_len(bytes) else {
        return Vec::new();
    };
    member_pubs_trailer(&bytes[prefix..]).unwrap_or_default()
}

/// Append the room's public keys so a relay can verify the certificate
/// without a side channel. A frame that already carries them is unchanged.
pub fn attach_member_pubs(frame: Vec<u8>, pubs: &[[u8; 32]]) -> Result<Vec<u8>, Error> {
    if pubs.is_empty() || pubs.len() > MAX_MEMBERS {
        return Err(Error::EmptyMembers);
    }
    decode(&frame, MAX_MEMBERS)?;
    if !member_pubs_in(&frame).is_empty() {
        return Ok(frame);
    }
    let mut out = frame;
    let count = u16::try_from(pubs.len()).map_err(|_| Error::BadFrame)?;
    out.extend_from_slice(&count.to_be_bytes());
    for key in pubs {
        out.extend_from_slice(key);
    }
    Ok(out)
}

fn signature_prefix_len(bytes: &[u8]) -> Result<usize, Error> {
    if bytes.len() < HEADER_LEN + 2 {
        return Err(Error::BadFrame);
    }
    let mut len_bytes = [0u8; 4];
    len_bytes.copy_from_slice(&bytes[57..61]);
    let body_len = u32::from_be_bytes(len_bytes) as usize;
    if body_len > MAX_PLAINTEXT {
        return Err(Error::TooLong);
    }
    let sig_at = HEADER_LEN.checked_add(body_len).ok_or(Error::BadFrame)?;
    let rest = bytes.get(sig_at + 2..).ok_or(Error::BadFrame)?;
    let sig_count = u16::from_be_bytes([bytes[sig_at], bytes[sig_at + 1]]) as usize;
    if sig_count == 0 || sig_count > MAX_MEMBERS {
        return Err(Error::BadFrame);
    }
    let sig_bytes = sig_count.checked_mul(SIG_LEN).ok_or(Error::BadFrame)?;
    if rest.len() < sig_bytes {
        return Err(Error::BadFrame);
    }
    Ok(sig_at + 2 + sig_bytes)
}

fn member_pubs_trailer(tail: &[u8]) -> Option<Vec<[u8; 32]>> {
    if tail.is_empty() {
        return Some(Vec::new());
    }
    if tail.len() < 2 {
        return None;
    }
    let count = u16::from_be_bytes([tail[0], tail[1]]) as usize;
    if count == 0 || count > MAX_MEMBERS || tail.len() != 2 + count * 32 {
        return None;
    }
    let mut pubs = Vec::with_capacity(count);
    for chunk in tail[2..].chunks(32) {
        let mut key = [0u8; 32];
        key.copy_from_slice(chunk);
        pubs.push(key);
    }
    Some(pubs)
}

/// `certificate_complete` for the public keys a relay can be given.
/// An empty list, a key that does not parse, or a partial signature list
/// is not a certificate.
pub fn certificate_complete_pubs(frame: &Frame, pubs: &[[u8; 32]]) -> bool {
    if pubs.is_empty() || pubs.len() > MAX_MEMBERS {
        return false;
    }
    let mut members = Vec::with_capacity(pubs.len());
    for bytes in pubs {
        let Ok(key) = VerifyingKey::from_bytes(bytes) else {
            return false;
        };
        members.push(key);
    }
    certificate_complete(frame, &members)
}
