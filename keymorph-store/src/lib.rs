//! At-rest wrapper. The message cipher stays the pad.
//!
//! Share A is 32 device-bound bytes, released by the enclave or StrongBox
//! after the person unlocks the device. It is not a synced passkey. Share B
//! is Argon2id over the code. The wrapping key is HKDF-SHA-256. The file body
//! is XOR with SHA-256(key || counter), then HMAC-SHA-256, so a wrong code
//! does not return a plaintext. None of that replaces `pad`.

use argon2::{Algorithm, Argon2, Params, Version};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

pub const PRODUCT_MEMORY_KIB: u32 = 64 * 1024;
pub const PRODUCT_ITERATIONS: u32 = 3;
pub const PRODUCT_PARALLELISM: u32 = 1;
const MIN_CODE: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Policy {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

impl Policy {
    pub const fn product() -> Self {
        Self {
            memory_kib: PRODUCT_MEMORY_KIB,
            iterations: PRODUCT_ITERATIONS,
            parallelism: PRODUCT_PARALLELISM,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sealed {
    pub salt: [u8; 16],
    pub mac: [u8; 32],
    pub body: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoreError {
    Code,
    Policy,
    Unlock,
    Empty,
}

/// `share_a` is the device-bound half. `code` is the typed half, at least 8 bytes.
pub fn seal(
    share_a: &[u8; 32],
    code: &[u8],
    conv: &[u8; 16],
    plaintext: &[u8],
    policy: Policy,
) -> Result<Sealed, StoreError> {
    if plaintext.is_empty() {
        return Err(StoreError::Empty);
    }
    if code.len() < MIN_CODE {
        return Err(StoreError::Code);
    }
    let mut salt = [0u8; 16];
    getrandom::getrandom(&mut salt).map_err(|_| StoreError::Policy)?;
    let mut key = wrapping_key(share_a, code, conv, &salt, policy)?;
    let body = xor_stream(&key, plaintext);
    let mac = hmac_sha256(&key, &body);
    key.zeroize();
    Ok(Sealed { salt, mac, body })
}

pub fn open(
    share_a: &[u8; 32],
    code: &[u8],
    conv: &[u8; 16],
    sealed: &Sealed,
    policy: Policy,
) -> Result<Vec<u8>, StoreError> {
    if code.len() < MIN_CODE {
        return Err(StoreError::Code);
    }
    let mut key = wrapping_key(share_a, code, conv, &sealed.salt, policy)?;
    let mac = hmac_sha256(&key, &sealed.body);
    if !ct_eq(&mac, &sealed.mac) {
        key.zeroize();
        return Err(StoreError::Unlock);
    }
    let plain = xor_stream(&key, &sealed.body);
    key.zeroize();
    Ok(plain)
}

fn wrapping_key(
    share_a: &[u8; 32],
    code: &[u8],
    conv: &[u8; 16],
    salt: &[u8; 16],
    policy: Policy,
) -> Result<[u8; 32], StoreError> {
    let mut share_b = [0u8; 32];
    let params = Params::new(policy.memory_kib, policy.iterations, policy.parallelism, Some(32))
        .map_err(|_| StoreError::Policy)?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    argon
        .hash_password_into(code, salt, &mut share_b)
        .map_err(|_| StoreError::Policy)?;
    let mut ikm = [0u8; 64];
    ikm[..32].copy_from_slice(share_a);
    ikm[32..].copy_from_slice(&share_b);
    share_b.zeroize();
    let key = hkdf_sha256(&ikm, conv, b"keymorph-wrap-v1");
    ikm.zeroize();
    Ok(key)
}

fn hkdf_sha256(ikm: &[u8], salt: &[u8], info: &[u8]) -> [u8; 32] {
    let prk = hmac_sha256(salt, ikm);
    let mut msg = Vec::with_capacity(info.len() + 1);
    msg.extend_from_slice(info);
    msg.push(1);
    hmac_sha256(&prk, &msg)
}

fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        block[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= block[i];
        opad[i] ^= block[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(message);
    let inner = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner);
    let dig = outer.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&dig);
    block.zeroize();
    out
}

fn xor_stream(key: &[u8; 32], data: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; data.len()];
    let mut offset = 0;
    let mut counter = 0u64;
    while offset < data.len() {
        let mut hasher = Sha256::new();
        hasher.update(key);
        hasher.update(b"keymorph-at-rest-v1");
        hasher.update(counter.to_be_bytes());
        let block = hasher.finalize();
        let n = (data.len() - offset).min(32);
        for i in 0..n {
            out[offset + i] = data[offset + i] ^ block[i];
        }
        offset += n;
        counter = counter.wrapping_add(1);
    }
    out
}

fn ct_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in left.iter().zip(right) {
        diff |= a ^ b;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    const FAST: Policy = Policy {
        memory_kib: 32,
        iterations: 1,
        parallelism: 1,
    };

    #[test]
    fn product_policy_is_the_stated_argon2id_choice() {
        let policy = Policy::product();
        assert_eq!(policy.memory_kib, 64 * 1024);
        assert_eq!(policy.iterations, 3);
        assert_eq!(policy.parallelism, 1);
    }

    #[test]
    fn wrong_code_and_wrong_device_share_do_not_open() {
        let share_a = [7u8; 32];
        let conv = [3u8; 16];
        let sealed = seal(&share_a, b"correct1", &conv, b"state-bytes", FAST).unwrap();
        let opened = open(&share_a, b"correct1", &conv, &sealed, FAST).unwrap();
        assert_eq!(opened, b"state-bytes");
        assert!(open(&share_a, b"wrongcode", &conv, &sealed, FAST).is_err());
        let other = [8u8; 32];
        assert!(open(&other, b"correct1", &conv, &sealed, FAST).is_err());
        assert!(seal(&share_a, b"short", &conv, b"state-bytes", FAST).is_err());
    }

    #[test]
    fn short_code_is_rejected_before_argon2() {
        assert_eq!(
            seal(&[1u8; 32], b"1234567", &[0u8; 16], b"x", FAST),
            Err(StoreError::Code)
        );
    }
}
