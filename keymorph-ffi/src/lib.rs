//! C ABI. Callers pass buffers they own. This crate does not return a
//! `char *` for a state, a pad, a code, or a key.

use std::ptr;

use keymorph_bootstrap::{chunk_state, Header, MemberCard};
use keymorph_core::safety::safety_number_of_canonical;
use keymorph_core::export_research_sample;
use keymorph_store::{seal, Policy, Sealed};
use zeroize::Zeroize;

fn entropy() -> impl rand_core::RngCore + rand_core::CryptoRng {
    struct Os;
    impl rand_core::RngCore for Os {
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
            getrandom::getrandom(dest).expect("os entropy");
        }
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
            self.fill_bytes(dest);
            Ok(())
        }
    }
    impl rand_core::CryptoRng for Os {}
    Os
}

/// Fill `out` with a pad from a fresh state. The conversation state is not read.
///
/// # Safety
/// `out` must be writable for `len` bytes. `len == 0` or a null `out` returns -1.
#[no_mangle]
pub unsafe extern "C" fn km_research_pad(out: *mut u8, len: usize) -> i32 {
    if out.is_null() || len == 0 {
        return -1;
    }
    let mut rng = entropy();
    let pad = export_research_sample(&mut rng, len);
    ptr::copy_nonoverlapping(pad.as_slice().as_ptr(), out, len);
    0
}

/// Write the 9-byte spoken safety number (`xxxx xxxx`) into `out`.
///
/// # Safety
/// Every pointer must be non-null and the lengths must match the buffers.
#[no_mangle]
pub unsafe extern "C" fn km_safety_number(
    version: u8,
    conv: *const u8,
    holder: u16,
    pubs: *const u8,
    member_count: usize,
    mailboxes: *const u8,
    canonical: *const u8,
    canonical_len: usize,
    out: *mut u8,
) -> i32 {
    if conv.is_null() || canonical.is_null() || out.is_null() {
        return -1;
    }
    if member_count > 0 && (pubs.is_null() || mailboxes.is_null()) {
        return -1;
    }
    let mut conv_bytes = [0u8; 16];
    ptr::copy_nonoverlapping(conv, conv_bytes.as_mut_ptr(), 16);
    let mut pubs_vec = Vec::with_capacity(member_count);
    let mut boxes = Vec::with_capacity(member_count);
    for index in 0..member_count {
        let mut public_key = [0u8; 32];
        let mut mailbox = [0u8; 16];
        ptr::copy_nonoverlapping(pubs.add(index * 32), public_key.as_mut_ptr(), 32);
        ptr::copy_nonoverlapping(mailboxes.add(index * 16), mailbox.as_mut_ptr(), 16);
        pubs_vec.push(public_key);
        boxes.push(mailbox);
    }
    let canonical_bytes = std::slice::from_raw_parts(canonical, canonical_len);
    let number = safety_number_of_canonical(
        version,
        &conv_bytes,
        holder,
        &pubs_vec,
        &boxes,
        canonical_bytes,
    );
    let bytes = number.as_bytes();
    if bytes.len() != 9 {
        return -1;
    }
    ptr::copy_nonoverlapping(bytes.as_ptr(), out, 9);
    0
}

/// How many QR payloads a state of `state_len` bytes needs.
#[no_mangle]
pub extern "C" fn km_state_chunk_count(state_len: usize) -> usize {
    if state_len == 0 {
        return 0;
    }
    state_len.div_ceil(keymorph_bootstrap::PAYLOAD)
}

/// Copy one state QR payload into `out`. `out_len` receives the encoded size.
///
/// # Safety
/// `state` is readable for `state_len`. `out` is writable for `out_cap`.
#[no_mangle]
pub unsafe extern "C" fn km_state_chunk(
    state: *const u8,
    state_len: usize,
    index: u16,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    if state.is_null() || out.is_null() || out_len.is_null() || state_len == 0 {
        return -1;
    }
    let bytes = std::slice::from_raw_parts(state, state_len);
    let Ok(chunks) = chunk_state(bytes) else {
        return -1;
    };
    let Some(chunk) = chunks.iter().find(|chunk| chunk.index == index) else {
        return -1;
    };
    let encoded = chunk.encode();
    if encoded.len() > out_cap {
        return -1;
    }
    ptr::copy_nonoverlapping(encoded.as_ptr(), out, encoded.len());
    *out_len = encoded.len();
    0
}

/// Zero `len` bytes. A null pointer is ignored.
///
/// # Safety
/// `buf` is writable for `len` bytes when it is non-null.
#[no_mangle]
pub unsafe extern "C" fn km_wipe(buf: *mut u8, len: usize) {
    if buf.is_null() || len == 0 {
        return;
    }
    let slice = std::slice::from_raw_parts_mut(buf, len);
    slice.zeroize();
}

/// Seal with the product Argon2id policy. `out` receives the salt, mac, and body.
///
/// # Safety
/// Pointers are non-null and the lengths describe the buffers.
#[no_mangle]
pub unsafe extern "C" fn km_seal(
    share_a: *const u8,
    code: *const u8,
    code_len: usize,
    conv: *const u8,
    plain: *const u8,
    plain_len: usize,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    if share_a.is_null() || code.is_null() || conv.is_null() || plain.is_null() || out.is_null() || out_len.is_null()
    {
        return -1;
    }
    let mut share = [0u8; 32];
    let mut room = [0u8; 16];
    ptr::copy_nonoverlapping(share_a, share.as_mut_ptr(), 32);
    ptr::copy_nonoverlapping(conv, room.as_mut_ptr(), 16);
    let code_bytes = std::slice::from_raw_parts(code, code_len);
    let plain_bytes = std::slice::from_raw_parts(plain, plain_len);
    let sealed = match seal(&share, code_bytes, &room, plain_bytes, Policy::product()) {
        Ok(sealed) => sealed,
        Err(_) => return -1,
    };
    let encoded = encode_sealed(&sealed);
    if encoded.len() > out_cap {
        return -1;
    }
    ptr::copy_nonoverlapping(encoded.as_ptr(), out, encoded.len());
    *out_len = encoded.len();
    share.zeroize();
    0
}

fn encode_sealed(sealed: &Sealed) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + 32 + sealed.body.len());
    out.extend_from_slice(&sealed.salt);
    out.extend_from_slice(&sealed.mac);
    out.extend_from_slice(&sealed.body);
    out
}

pub fn sealed_len(sealed: &Sealed) -> usize {
    encode_sealed(sealed).len()
}

pub fn host_header(card: MemberCard) -> Header {
    Header {
        version: 1,
        conv: [0u8; 16],
        holder: 0,
        members: vec![card],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn research_pad_fills_a_buffer_and_rejects_a_null() {
        let mut buf = [0u8; 64];
        let rc = unsafe { km_research_pad(buf.as_mut_ptr(), buf.len()) };
        assert_eq!(rc, 0);
        assert!(buf.iter().any(|byte| *byte != 0));
        assert_eq!(unsafe { km_research_pad(std::ptr::null_mut(), 16) }, -1);
    }

    #[test]
    fn wipe_clears_the_caller_buffer() {
        let mut buf = [9u8; 8];
        unsafe { km_wipe(buf.as_mut_ptr(), buf.len()) };
        assert_eq!(buf, [0u8; 8]);
    }

    #[test]
    fn state_chunk_roundtrip_through_the_abi() {
        let state = [5u8; 400];
        assert_eq!(km_state_chunk_count(state.len()), 3);
        let mut assembled = Vec::new();
        for index in 0..3u16 {
            let mut out = vec![0u8; 256];
            let mut len = 0usize;
            let rc = unsafe {
                km_state_chunk(
                    state.as_ptr(),
                    state.len(),
                    index,
                    out.as_mut_ptr(),
                    out.len(),
                    &mut len,
                )
            };
            assert_eq!(rc, 0);
            let chunk = keymorph_bootstrap::StateChunk::decode(&out[..len]).unwrap();
            assembled.extend_from_slice(&chunk.payload);
        }
        assert_eq!(assembled, state);
    }
}
