//! One chain, one live step, no acknowledgement.
//!
//! A device persists the child hash it will sign, and only then signs.
//! `Apply` runs only for a full strict certificate on that hash, with
//! `frame.n` equal to the local counter. The previous state is zeroized.

use std::collections::{BTreeMap, BTreeSet};

use ed25519_dalek::{SigningKey, VerifyingKey};
use rand_core::{CryptoRng, RngCore};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

use crate::frame::{
    attach_member_pubs, certificate_complete, child_hash, decode, mailbox_for, sign_hash,
    verify_strict_bytes, Frame, MemberSig, VERSION,
};
use crate::map::{fingerprint, State};
use crate::pad::{pad, xor_with_pad};
use crate::skew::{admits, live_skew};
use crate::wipe::wipe_bytes;
use crate::Error;

#[derive(Clone, PartialEq, Eq)]
struct DurableChoice {
    child: [u8; 32],
    plain: Vec<u8>,
    ciphertext: Vec<u8>,
}

impl Drop for DurableChoice {
    fn drop(&mut self) {
        self.plain.zeroize();
        self.ciphertext.zeroize();
        self.child.zeroize();
    }
}

#[derive(Clone, Default)]
pub struct MemoryStore {
    choices: BTreeMap<[u8; 32], DurableChoice>,
    pub fail_commit: bool,
}

impl MemoryStore {
    pub fn commit(
        &mut self,
        parent: [u8; 32],
        child: [u8; 32],
        plain: &[u8],
        ciphertext: &[u8],
    ) -> Result<(), Error> {
        if self.fail_commit {
            return Err(Error::NotDurable);
        }
        if let Some(existing) = self.choices.get(&parent) {
            if existing.child != child || existing.plain.as_slice() != plain {
                return Err(Error::AlreadyChosen);
            }
            return Ok(());
        }
        self.choices.insert(
            parent,
            DurableChoice {
                child,
                plain: plain.to_vec(),
                ciphertext: ciphertext.to_vec(),
            },
        );
        Ok(())
    }

    pub fn lookup(&self, parent: &[u8; 32]) -> Option<&[u8; 32]> {
        self.choices.get(parent).map(|choice| &choice.child)
    }

    pub fn is_empty(&self) -> bool {
        self.choices.is_empty()
    }

    fn choice(&self, parent: &[u8; 32]) -> Option<&DurableChoice> {
        self.choices.get(parent)
    }
}

#[derive(Clone)]
struct Chain {
    conv: [u8; 16],
    state: State,
    head: [u8; 32],
    counter: u64,
    holder: Option<u16>,
    members: Vec<VerifyingKey>,
    mailbox_ids: Vec<[u8; 16]>,
    messages: Vec<Vec<u8>>,
    destroyed: bool,
}

pub struct Device {
    index: u16,
    signing: SigningKey,
    chain: Chain,
    store: MemoryStore,
    mailbox_id: [u8; 16],
    released_frame: Option<Vec<u8>>,
}

impl std::fmt::Debug for Device {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Device(index={})", self.index)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApplyOutcome {
    Applied,
    AlreadyApplied,
    Unchanged,
}

/// The receipt a phone may send after it has decrypted a frame. It is that
/// member's existing signature on the child hash. It is not the plaintext,
/// the pad, or a hash of either.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecryptionReceipt {
    pub mailbox: [u8; 16],
    pub slot: [u8; 32],
    pub member: u16,
    pub signature: [u8; 64],
}

pub struct Mailbox {
    slots: BTreeMap<[u8; 32], Vec<u8>>,
}

impl Mailbox {
    pub fn new() -> Self {
        Self {
            slots: BTreeMap::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.slots.len()
    }

    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    pub fn frames(&self) -> impl Iterator<Item = &[u8]> {
        self.slots.values().map(Vec::as_slice)
    }

    /// One blob per parent. A frame whose proposer signature does not verify
    /// is not stored, so a front-run the holder did not sign never sits where
    /// a second ciphertext could cancel the pad.
    pub fn submit(
        &mut self,
        frame_bytes: &[u8],
        members: &[VerifyingKey],
        proposer: u16,
    ) -> Result<(), Error> {
        let frame = decode(frame_bytes, members.len())?;
        let pubs: Vec<[u8; 32]> = members.iter().map(VerifyingKey::to_bytes).collect();
        let hash = frame.child_hash(&pubs);
        let Some(sig) = frame.signatures.iter().find(|sig| sig.index == proposer) else {
            return Err(Error::Signature);
        };
        let Some(key) = members.get(usize::from(proposer)) else {
            return Err(Error::Signature);
        };
        if !verify_strict_bytes(key, &hash, &sig.signature) {
            return Err(Error::Signature);
        }
        verified_signatures(&frame, members, &hash)?;
        if let Some(existing) = self.slots.get(&frame.parent) {
            let old = decode(existing, members.len())?;
            if old.ciphertext != frame.ciphertext {
                return Err(Error::SecondCiphertext);
            }
            if frame.signatures.len() >= old.signatures.len() {
                self.slots.insert(frame.parent, frame_bytes.to_vec());
            }
            return Ok(());
        }
        self.slots.insert(frame.parent, frame_bytes.to_vec());
        Ok(())
    }
}

fn verified_signatures(frame: &Frame, members: &[VerifyingKey], hash: &[u8; 32]) -> Result<(), Error> {
    let mut seen = BTreeSet::new();
    for sig in &frame.signatures {
        let index = usize::from(sig.index);
        if index >= members.len() || !seen.insert(sig.index) {
            return Err(Error::Signature);
        }
        if !verify_strict_bytes(&members[index], hash, &sig.signature) {
            return Err(Error::Signature);
        }
    }
    Ok(())
}

impl Default for Mailbox {
    fn default() -> Self {
        Self::new()
    }
}

pub struct RecordingRelay {
    pub deleted: Vec<[u8; 16]>,
}

impl RecordingRelay {
    pub fn new() -> Self {
        Self {
            deleted: Vec::new(),
        }
    }

    pub fn delete(&mut self, mailbox_id: [u8; 16]) {
        self.deleted.push(mailbox_id);
    }
}

impl Default for RecordingRelay {
    fn default() -> Self {
        Self::new()
    }
}

pub fn genesis_head(conv: &[u8; 16]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"keymorph-genesis-v1");
    hasher.update(conv);
    let dig = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&dig);
    out
}

pub fn eligible_member(head: &[u8; 32], member_count: usize) -> Result<usize, Error> {
    if member_count == 0 {
        return Err(Error::EmptyMembers);
    }
    let dig = Sha256::digest(head);
    Ok(usize::from(dig[0]) % member_count)
}

pub fn reject_member_bytes(bytes: &[u8; 32]) -> Result<(), Error> {
    if *bytes == [0u8; 32] {
        return Err(Error::ZeroKey);
    }
    VerifyingKey::from_bytes(bytes).map_err(|_| Error::ZeroKey)?;
    Ok(())
}

pub fn validate_member_keys(keys: &[VerifyingKey]) -> Result<(), Error> {
    if keys.is_empty() {
        return Err(Error::EmptyMembers);
    }
    let mut seen: BTreeMap<[u8; 32], ()> = BTreeMap::new();
    for key in keys {
        let bytes = key.to_bytes();
        if bytes == [0u8; 32] {
            return Err(Error::ZeroKey);
        }
        if seen.insert(bytes, ()).is_some() {
            return Err(Error::DuplicateKey);
        }
    }
    Ok(())
}

impl Device {
    pub fn bootstrap<R: RngCore + CryptoRng + ?Sized>(
        state: State,
        conv: [u8; 16],
        holder: u16,
        keys: Vec<SigningKey>,
        mailbox_ids: Vec<[u8; 16]>,
        _rng: &mut R,
    ) -> Result<Vec<Device>, Error> {
        if keys.is_empty() || keys.len() != mailbox_ids.len() {
            return Err(Error::EmptyMembers);
        }
        let members: Vec<VerifyingKey> = keys.iter().map(SigningKey::verifying_key).collect();
        validate_member_keys(&members)?;
        if usize::from(holder) >= members.len() {
            return Err(Error::NotProposer);
        }
        let head = genesis_head(&conv);
        let mut devices = Vec::with_capacity(keys.len());
        for (index, signing) in keys.into_iter().enumerate() {
            devices.push(Device {
                index: index as u16,
                signing,
                mailbox_id: mailbox_ids[index],
                store: MemoryStore::default(),
                released_frame: None,
                chain: Chain {
                    conv,
                    state: state.clone(),
                    head,
                    counter: 0,
                    holder: Some(holder),
                    members: members.clone(),
                    mailbox_ids: mailbox_ids.clone(),
                    messages: Vec::new(),
                    destroyed: false,
                },
            });
        }
        Ok(devices)
    }

    pub fn index(&self) -> u16 {
        self.index
    }

    pub fn head(&self) -> [u8; 32] {
        self.chain.head
    }

    pub fn counter(&self) -> u64 {
        self.chain.counter
    }

    pub fn holder(&self) -> Option<u16> {
        self.chain.holder
    }

    pub fn is_destroyed(&self) -> bool {
        self.chain.destroyed
    }

    pub fn mailbox_id(&self) -> [u8; 16] {
        self.mailbox_id
    }

    pub fn member_pubs(&self) -> Vec<[u8; 32]> {
        self.chain.members.iter().map(VerifyingKey::to_bytes).collect()
    }

    pub fn mailbox_ids(&self) -> &[ [u8; 16] ] {
        &self.chain.mailbox_ids
    }

    pub fn state_fingerprint(&self) -> Result<[u8; 32], Error> {
        if self.chain.destroyed {
            return Err(Error::Destroyed);
        }
        Ok(fingerprint(&self.chain.state))
    }

    pub fn message_rows(&self) -> Result<Vec<Vec<u8>>, Error> {
        if self.chain.destroyed {
            return Err(Error::Destroyed);
        }
        Ok(self.chain.messages.clone())
    }

    pub fn identity_public(&self) -> Result<[u8; 32], Error> {
        if self.chain.destroyed {
            return Err(Error::Destroyed);
        }
        Ok(self.signing.verifying_key().to_bytes())
    }

    pub fn signed_child(&self) -> Option<[u8; 32]> {
        self.store.lookup(&self.chain.head).copied()
    }

    pub fn store_is_empty(&self) -> bool {
        self.store.is_empty()
    }

    pub fn fail_next_commit(&mut self) {
        self.store.fail_commit = true;
    }

    pub fn allow_commit(&mut self) {
        self.store.fail_commit = false;
    }

    /// A restarted process keeps the durable choice and the chain, and loses
    /// any signature bytes that were not committed. It will not sign a second
    /// hash for that parent.
    pub fn restarted(&self) -> Self {
        Self {
            index: self.index,
            signing: self.signing.clone(),
            chain: self.chain.clone(),
            store: self.store.clone(),
            mailbox_id: self.mailbox_id,
            released_frame: None,
        }
    }

    pub fn observe_clock(&mut self, _unix_ms: u64) {}

    pub fn observe_ack(&mut self, _ack: &[u8]) {}

    pub fn propose(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, Error> {
        self.ensure_live()?;
        let proposer = self.proposer_for(plaintext)?;
        if proposer != self.index {
            return Err(Error::NotProposer);
        }
        self.seal(plaintext, true)
    }

    pub fn co_sign(&mut self, frame_bytes: &[u8]) -> Result<Vec<u8>, Error> {
        self.ensure_live()?;
        let frame = decode(frame_bytes, self.chain.members.len())?;
        self.check_open_frame(&frame)?;
        let plain = self.recover(&frame.ciphertext)?;
        let proposer = self.proposer_for(&plain)?;
        let hash = frame.child_hash(&self.member_pubs());
        let Some(proposer_sig) = frame.signatures.iter().find(|sig| sig.index == proposer) else {
            return Err(Error::Signature);
        };
        let Some(key) = self.chain.members.get(usize::from(proposer)) else {
            return Err(Error::Signature);
        };
        if !verify_strict_bytes(key, &hash, &proposer_sig.signature) {
            return Err(Error::Signature);
        }
        if let Some(existing) = self.store.choice(&self.chain.head) {
            if existing.child != hash {
                return Err(Error::AlreadyChosen);
            }
        } else {
            self.store
                .commit(self.chain.head, hash, &plain, &frame.ciphertext)?;
        }
        let mut sigs = frame.signatures.clone();
        let own = sign_hash(&self.signing, &hash);
        if let Some(slot) = sigs.iter_mut().find(|sig| sig.index == self.index) {
            slot.signature = own;
        } else {
            sigs.push(MemberSig {
                index: self.index,
                signature: own,
            });
        }
        let signed = Frame {
            signatures: sigs,
            ..frame
        };
        self.export_frame(signed)
    }

    pub fn apply_frame(&mut self, frame_bytes: &[u8]) -> ApplyOutcome {
        if self.chain.destroyed {
            return ApplyOutcome::Unchanged;
        }
        let Ok(frame) = decode(frame_bytes, self.chain.members.len()) else {
            return ApplyOutcome::Unchanged;
        };
        if frame.conv != self.chain.conv || frame.version != VERSION {
            return ApplyOutcome::Unchanged;
        }
        let hash = frame.child_hash(&self.member_pubs());
        if frame.parent != self.chain.head {
            if self.chain.head == hash && self.chain.counter == frame.counter.saturating_add(1) {
                return ApplyOutcome::AlreadyApplied;
            }
            return ApplyOutcome::Unchanged;
        }
        if frame.counter != self.chain.counter {
            return ApplyOutcome::Unchanged;
        }
        if !certificate_complete(&frame, &self.chain.members) {
            return ApplyOutcome::Unchanged;
        }
        if let Some(existing) = self.store.lookup(&self.chain.head) {
            if *existing != hash {
                return ApplyOutcome::Unchanged;
            }
        }
        let Ok(plain) = self.recover(&frame.ciphertext) else {
            return ApplyOutcome::Unchanged;
        };
        let Ok(proposer) = self.proposer_for(&plain) else {
            return ApplyOutcome::Unchanged;
        };
        let mut next = self.chain.state.clone();
        live_skew(&mut next, self.chain.counter, &plain);
        self.chain.state.zeroize();
        self.chain.state = next;
        self.chain.head = hash;
        self.chain.counter = self.chain.counter.saturating_add(1);
        self.chain.holder = next_holder(self.chain.holder, proposer, &plain);
        self.chain.messages.push(plain.clone());
        if plain.first() == Some(&0x04) {
            self.wipe_local();
        }
        let _ = self.store.commit(frame.parent, hash, &plain, &frame.ciphertext);
        ApplyOutcome::Applied
    }

    pub fn release_to(&mut self, mailbox: &mut Mailbox, frame_bytes: &[u8]) -> Result<(), Error> {
        let frame = decode(frame_bytes, self.chain.members.len())?;
        let Some(choice) = self.store.choice(&frame.parent) else {
            return Err(Error::SecondCiphertext);
        };
        if choice.ciphertext.as_slice() != frame.ciphertext.as_slice() {
            return Err(Error::SecondCiphertext);
        }
        let plain = self.recover(&frame.ciphertext)?;
        let proposer = self.proposer_for(&plain)?;
        mailbox.submit(frame_bytes, &self.chain.members, proposer)
    }

    /// What a modified client can build. It does not persist a choice and it
    /// does not release the bytes onto the mailbox.
    pub fn malicious_ciphertext(&self, plaintext: &[u8]) -> Result<Vec<u8>, Error> {
        let key_stream = pad(&self.chain.state, plaintext.len());
        let ciphertext = xor_with_pad(plaintext, key_stream.as_slice());
        let hash = child_hash(
            VERSION,
            &self.chain.conv,
            &self.chain.head,
            self.chain.counter,
            &ciphertext,
            &self.member_pubs(),
        );
        let frame = Frame {
            version: VERSION,
            conv: self.chain.conv,
            parent: self.chain.head,
            counter: self.chain.counter,
            ciphertext,
            signatures: vec![MemberSig {
                index: self.index,
                signature: sign_hash(&self.signing, &hash),
            }],
        };
        self.export_frame(frame)
    }

    pub fn destroy(&mut self, relay: &mut RecordingRelay) {
        let id = self.mailbox_id;
        relay.delete(id);
        self.wipe_local();
    }

    /// Local destroy. If this device is the holder, a `0x04` proposal is
    /// queued and returned. The caller sends it. This function does not wait
    /// for the other members. The relay delete uses the mailbox id, then the
    /// id is wiped.
    pub fn kill_switch(&mut self, relay: &mut RecordingRelay) -> Option<Vec<u8>> {
        let proposal = if !self.chain.destroyed && self.chain.holder == Some(self.index) {
            self.propose(&[0x04]).ok()
        } else {
            None
        };
        let id = self.mailbox_id;
        relay.delete(id);
        self.wipe_local();
        proposal
    }

    pub fn ingest_mailbox(&mut self, bytes: &[u8]) -> ApplyOutcome {
        // A state encoding is not a frame. Parsing it must not install a state.
        self.apply_frame(bytes)
    }

    /// After a successful decrypt, the receipt is this member's signature
    /// already on the frame. A failed decrypt returns nothing, and this does
    /// not move the chain.
    pub fn receipt_after_decrypt(&self, frame_bytes: &[u8]) -> Option<DecryptionReceipt> {
        if self.chain.destroyed {
            return None;
        }
        let Ok(frame) = decode(frame_bytes, self.chain.members.len()) else {
            return None;
        };
        if frame.version != VERSION || frame.conv != self.chain.conv {
            return None;
        }
        let mut plain = match self.recover(&frame.ciphertext) {
            Ok(plain) => plain,
            Err(_) => return None,
        };
        plain.zeroize();
        let Some(on_frame) = frame.signatures.iter().find(|sig| sig.index == self.index) else {
            return None;
        };
        let hash = frame.child_hash(&self.member_pubs());
        let Some(key) = self.chain.members.get(usize::from(self.index)) else {
            return None;
        };
        if !verify_strict_bytes(key, &hash, &on_frame.signature) {
            return None;
        }
        Some(DecryptionReceipt {
            mailbox: self.mailbox_id,
            slot: frame.parent,
            member: self.index,
            signature: on_frame.signature,
        })
    }

    fn wipe_local(&mut self) {
        self.chain.state.zeroize();
        // Drop zeroizes the seed. The replacement is not a live identity.
        self.signing = SigningKey::from_bytes(&[0u8; 32]);
        wipe_bytes(&mut self.mailbox_id);
        if let Some(frame) = self.released_frame.as_mut() {
            wipe_bytes(frame);
        }
        self.released_frame = None;
        for row in &mut self.chain.messages {
            wipe_bytes(row);
        }
        self.chain.messages.clear();
        self.store.choices.clear();
        self.chain.destroyed = true;
        self.chain.holder = None;
    }

    fn ensure_live(&self) -> Result<(), Error> {
        if self.chain.destroyed {
            Err(Error::Destroyed)
        } else {
            Ok(())
        }
    }

    fn seal(&mut self, plaintext: &[u8], release: bool) -> Result<Vec<u8>, Error> {
        let parent = self.chain.head;
        if let Some(existing) = self.store.choice(&parent) {
            if existing.plain.as_slice() != plaintext {
                return Err(Error::AlreadyChosen);
            }
            return self.finish_frame(&existing.ciphertext.clone(), plaintext, release);
        }
        let key_stream = pad(&self.chain.state, plaintext.len());
        let ciphertext = xor_with_pad(plaintext, key_stream.as_slice());
        let hash = child_hash(
            VERSION,
            &self.chain.conv,
            &parent,
            self.chain.counter,
            &ciphertext,
            &self.member_pubs(),
        );
        self.store
            .commit(parent, hash, plaintext, &ciphertext)?;
        self.finish_frame(&ciphertext, plaintext, release)
    }

    fn finish_frame(
        &mut self,
        ciphertext: &[u8],
        plaintext: &[u8],
        release: bool,
    ) -> Result<Vec<u8>, Error> {
        let hash = child_hash(
            VERSION,
            &self.chain.conv,
            &self.chain.head,
            self.chain.counter,
            ciphertext,
            &self.member_pubs(),
        );
        let frame = Frame {
            version: VERSION,
            conv: self.chain.conv,
            parent: self.chain.head,
            counter: self.chain.counter,
            ciphertext: ciphertext.to_vec(),
            signatures: vec![MemberSig {
                index: self.index,
                signature: sign_hash(&self.signing, &hash),
            }],
        };
        let bytes = self.export_frame(frame)?;
        if release {
            self.released_frame = Some(bytes.clone());
        }
        let _ = plaintext;
        Ok(bytes)
    }

    fn export_frame(&self, frame: Frame) -> Result<Vec<u8>, Error> {
        attach_member_pubs(frame.encode()?, &self.member_pubs())
    }

    fn check_open_frame(&self, frame: &Frame) -> Result<(), Error> {
        if frame.version != VERSION || frame.conv != self.chain.conv {
            return Err(Error::BadFrame);
        }
        if frame.parent != self.chain.head || frame.counter != self.chain.counter {
            return Err(Error::Counter);
        }
        Ok(())
    }

    fn recover(&self, ciphertext: &[u8]) -> Result<Vec<u8>, Error> {
        let key_stream = pad(&self.chain.state, ciphertext.len());
        let plain = xor_with_pad(ciphertext, key_stream.as_slice());
        self.proposer_for(&plain)?;
        Ok(plain)
    }

    fn proposer_for(&self, plaintext: &[u8]) -> Result<u16, Error> {
        admits(self.chain.counter, plaintext, self.chain.members.len())?;
        let eligible = eligible_member(&self.chain.head, self.chain.members.len())? as u16;
        match plaintext.first().copied() {
            Some(0x01 | 0x02 | 0x04 | 0x05) => self.chain.holder.ok_or(Error::NotProposer),
            Some(0x03) => {
                if self.chain.holder.is_some() {
                    return Err(Error::NotProposer);
                }
                Ok(eligible)
            }
            _ => Err(Error::NotCanonical),
        }
    }
}

#[cfg(test)]
impl Device {
    pub(crate) fn test_sign(&self, hash: &[u8; 32]) -> [u8; 64] {
        sign_hash(&self.signing, hash)
    }

    pub(crate) fn test_state(&self) -> &State {
        &self.chain.state
    }

    pub(crate) fn test_members(&self) -> &[VerifyingKey] {
        &self.chain.members
    }
}

fn next_holder(current: Option<u16>, proposer: u16, plain: &[u8]) -> Option<u16> {
    match plain.first().copied() {
        Some(0x02) if plain.len() == 3 => {
            let idx = u16::from_be_bytes([plain[1], plain[2]]);
            if idx == 0xffff {
                None
            } else {
                Some(idx)
            }
        }
        Some(0x03) => Some(proposer),
        Some(0x04) => None,
        _ => current,
    }
}

/// Convenience for tests and the analyzer: one fresh room.
struct OsEntropy;

impl RngCore for OsEntropy {
    fn next_u32(&mut self) -> u32 {
        let mut buf = [0u8; 4];
        self.fill_bytes(&mut buf);
        u32::from_le_bytes(buf)
    }

    fn next_u64(&mut self) -> u64 {
        let mut buf = [0u8; 8];
        self.fill_bytes(&mut buf);
        u64::from_le_bytes(buf)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        if let Err(err) = getrandom::getrandom(dest) {
            panic!("os entropy unavailable: {err}");
        }
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for OsEntropy {}

pub fn room(members: usize, state: State, conv: [u8; 16]) -> Result<Vec<Device>, Error> {
    let mut entropy = OsEntropy;
    let mut keys = Vec::with_capacity(members);
    for _ in 0..members {
        keys.push(SigningKey::generate(&mut entropy));
    }
    let pubs: Vec<[u8; 32]> = keys.iter().map(|key| key.verifying_key().to_bytes()).collect();
    let boxes: Vec<[u8; 16]> = (0..members)
        .map(|index| mailbox_for(&pubs, index as u16))
        .collect();
    Device::bootstrap(state, conv, 0, keys, boxes, &mut entropy)
}
