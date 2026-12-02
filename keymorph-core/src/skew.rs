//! The only live step.
//!
//! `W = u64be(n) || P`. For each byte `w_j`, add it into agent `j mod 32` and
//! wrap with signed mod 256. Then one factor-0 evolution. No `Φ_km`, no
//! `Φ_java`, no sine.
//!
//! Admitted plaintexts are at most 32 bytes, so no two plaintext bytes share
//! a residue class, and the all-zero bucket vector is rejected. The length-89
//! cancelling plaintext and the 80-byte `0x05` collision are not admitted.
//! The raw fold still implements Definition 8, so those two byte strings do
//! land on one successor if someone calls [`live_skew`] directly.

use crate::map::{evolve_factor0, wrap, State, N};
use crate::Error;

/// One frame's plaintext, type byte included. Longer text is several frames.
pub const MAX_PLAINTEXT: usize = 32;

pub fn live_skew(live: &mut State, n: u64, plaintext: &[u8]) {
    let counter = n.to_be_bytes();
    for (j, byte) in counter
        .into_iter()
        .chain(plaintext.iter().copied())
        .enumerate()
    {
        let agent = j % N;
        let sum = i32::from(live.agents[agent].level) + i32::from(byte);
        live.agents[agent].level = wrap(sum);
    }
    evolve_factor0(live);
}

/// Sum of `W` bytes in each residue class, modulo 256, in `0..256`.
pub fn bucket_sums(n: u64, plaintext: &[u8]) -> [u16; N] {
    let mut sums = [0u16; N];
    let counter = n.to_be_bytes();
    for (j, byte) in counter
        .into_iter()
        .chain(plaintext.iter().copied())
        .enumerate()
    {
        sums[j % N] = (sums[j % N] + u16::from(byte)) % 256;
    }
    sums
}

pub fn buckets_cancel(n: u64, plaintext: &[u8]) -> bool {
    bucket_sums(n, plaintext).iter().all(|s| *s == 0)
}

/// Shape check. Does not look at bucket uniqueness.
fn admits_shape(n: u64, plaintext: &[u8], member_count: usize) -> Result<(), Error> {
    if plaintext.is_empty() {
        return Err(Error::Empty);
    }
    if plaintext.len() > MAX_PLAINTEXT {
        return Err(Error::TooLong);
    }
    let _ = n;
    match plaintext[0] {
        0x01 => {
            let text = plaintext.get(1..).ok_or(Error::NotCanonical)?;
            if text.is_empty() || text.len() > 31 || std::str::from_utf8(text).is_err() {
                return Err(Error::NotCanonical);
            }
        }
        0x02 => {
            if plaintext.len() != 3 {
                return Err(Error::NotCanonical);
            }
            let idx = u16::from_be_bytes([plaintext[1], plaintext[2]]);
            if idx != 0xffff && usize::from(idx) >= member_count {
                return Err(Error::NotCanonical);
            }
        }
        0x03 | 0x04 => {
            if plaintext.len() != 1 {
                return Err(Error::NotCanonical);
            }
        }
        0x05 => {
            if plaintext.len() < 10 {
                return Err(Error::NotCanonical);
            }
            let seq = u32::from_be_bytes(take4(plaintext, 1)?);
            let count = u32::from_be_bytes(take4(plaintext, 5)?);
            let payload = &plaintext[9..];
            if count < 1 || seq >= count || payload.is_empty() {
                return Err(Error::NotCanonical);
            }
            // Chunk bytes are raw. A split UTF-8 sequence is admissible.
        }
        _ => return Err(Error::NotCanonical),
    }
    Ok(())
}

/// Admission. A plaintext longer than 32 bytes, an all-zero bucket vector, or a
/// zero-extension of a shorter admitted plaintext is rejected. The raw fold is
/// unchanged: [`live_skew`] of the review's colliding pair still agrees.
pub fn admits(n: u64, plaintext: &[u8], member_count: usize) -> Result<(), Error> {
    admits_shape(n, plaintext, member_count)?;
    if buckets_cancel(n, plaintext) {
        return Err(Error::Cancelling);
    }
    let mine = bucket_sums(n, plaintext);
    for len in 1..plaintext.len() {
        if bucket_sums(n, &plaintext[..len]) == mine
            && admits_shape(n, &plaintext[..len], member_count).is_ok()
        {
            return Err(Error::Cancelling);
        }
    }
    Ok(())
}

fn take4(bytes: &[u8], at: usize) -> Result<[u8; 4], Error> {
    let s = bytes.get(at..at + 4).ok_or(Error::NotCanonical)?;
    let mut out = [0u8; 4];
    out.copy_from_slice(s);
    Ok(out)
}

/// Length-89 `0x05` (`seq = 0`, `count = 1`, 80-byte payload) whose bucket
/// sums are all zero at `n`. This is the review fixture. It is not admitted.
pub fn cancelling_length_89(n: u64) -> Vec<u8> {
    let mut plain = vec![0u8; 89];
    plain[0] = 0x05;
    plain[5..9].copy_from_slice(&1u32.to_be_bytes());
    let mut fixed = [0i32; N];
    let counter = n.to_be_bytes();
    for (j, byte) in counter.into_iter().enumerate() {
        fixed[j % N] += i32::from(byte);
    }
    // W[8] is the type byte. W[9..17) is seq and count. Payload is W[17..97).
    fixed[8 % N] += 0x05;
    fixed[16 % N] += 1; // the last byte of count = 1
    let mut groups: [Vec<usize>; N] = std::array::from_fn(|_| Vec::new());
    for j in 17..97 {
        groups[j % N].push(j);
    }
    for residue in 0..N {
        let group = &groups[residue];
        if group.is_empty() {
            continue;
        }
        let need = (256 - (fixed[residue].rem_euclid(256) as i32)) % 256;
        let last = group[group.len() - 1];
        plain[last - 8] = need as u8;
    }
    plain
}

/// The review's colliding `0x05` pair at `n = 7`: payload bytes 20 and 52,
/// which are the same residue, differ by `+3` and `-3`.
pub fn collision_0x05_pair() -> (Vec<u8>, Vec<u8>) {
    let mut first = vec![0u8; 89];
    first[0] = 0x05;
    first[5..9].copy_from_slice(&1u32.to_be_bytes());
    first[9 + 20] = 10;
    first[9 + 52] = 10;
    let mut second = first.clone();
    second[9 + 20] = 13;
    second[9 + 52] = 7;
    (first, second)
}
