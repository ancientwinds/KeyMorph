//! KeyMorph cryptographic core.
//!
//! The cipher is the message-length exclusive-or of a factor-0 clone walk.
//! It is not ChaCha20, AES, or a key-derivation function. There is one live
//! step: fold each byte of the big-endian counter and the raw plaintext into
//! agent `j mod 32`, wrap with signed mod 256, then one factor-0 evolution.
//! That step runs only inside `Apply`, after a full canonical certificate.
//!
//! This crate does not log. `Debug` on secret types is redacted.

#![forbid(unsafe_code)]

pub mod chain;
pub mod frame;
pub mod map;
pub mod pad;
pub mod safety;
pub mod skew;
pub mod transcript;
pub mod wipe;

pub use chain::{ApplyOutcome, DecryptionReceipt, Device, Mailbox, MemoryStore, RecordingRelay};
pub use frame::Frame;
pub use map::{
    fingerprint, kappa, rule_index, wrap, wrap_signed_mod, Agent, State, N,
};
pub use pad::{export_research_sample, pad, recover_without_state, Pad};
pub use safety::safety_number;
pub use skew::{admits, bucket_sums, live_skew, MAX_PLAINTEXT};
pub use transcript::transcript;

#[cfg(test)]
mod review_tests;

/// Errors carry no state, pad, or plaintext bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Empty,
    TooLong,
    NotProposer,
    NotCanonical,
    Cancelling,
    BadFrame,
    Signature,
    Counter,
    AlreadyChosen,
    NotDurable,
    DuplicateKey,
    ZeroKey,
    Destroyed,
    SecondCiphertext,
    EmptyMembers,
    NotAFrame,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for Error {}
