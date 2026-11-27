//! Definition 7. A clone walks factor 0 and the live state is not written.
//!
//! This is not `ChaoticSystem.generateByteKey`. That method can skip the
//! current block and can stop one byte short of the last evolution. `pad`
//! is the concatenation `κ(S) || κ(E_0(S)) || …` truncated to the request.

use rand_core::{CryptoRng, RngCore};
use zeroize::Zeroize;

use crate::map::{evolve_factor0, kappa, State, N};

/// Pad bytes. Dropped buffers are zeroized. `Debug` does not print them.
pub struct Pad {
    bytes: Vec<u8>,
}

impl Pad {
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes
    }

    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
}

impl std::fmt::Debug for Pad {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Pad(redacted)")
    }
}

impl Drop for Pad {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

impl Zeroize for Pad {
    fn zeroize(&mut self) {
        self.bytes.zeroize();
    }
}

pub fn pad(live: &State, n_bytes: usize) -> Pad {
    if n_bytes == 0 {
        return Pad { bytes: Vec::new() };
    }
    let mut clone = live.clone();
    let mut out = Vec::with_capacity(n_bytes);
    while out.len() < n_bytes {
        let block = kappa(&clone);
        let need = n_bytes - out.len();
        let take = need.min(N);
        out.extend_from_slice(&block[..take]);
        evolve_factor0(&mut clone);
    }
    clone.zeroize();
    Pad { bytes: out }
}

pub fn xor_with_pad(message: &[u8], pad_bytes: &[u8]) -> Vec<u8> {
    message
        .iter()
        .zip(pad_bytes.iter())
        .map(|(a, b)| a ^ b)
        .collect()
}

/// Research export. Always a fresh generated state, never the conversation.
pub fn export_research_sample<R: RngCore + CryptoRng + ?Sized>(rng: &mut R, len: usize) -> Pad {
    let fresh = State::generate(rng);
    pad(&fresh, len)
}

/// An outsider who was not given the state does not obtain a plaintext.
/// This returns nothing. It is not a decryption oracle.
pub fn recover_without_state(_ciphertext: &[u8]) -> Option<Vec<u8>> {
    None
}
