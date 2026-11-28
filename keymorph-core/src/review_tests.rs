//! The tests named in the adversarial review. An attack that still works
//! fails the assertion. The raw Definition 8 fold is not rewritten to hide
//! the length-89 collision; those plaintexts are rejected before Apply.

use ed25519_dalek::{Signature, SigningKey};
use rand_core::{CryptoRng, RngCore};
use sha2::{Digest, Sha256};

use crate::chain::{eligible_member, genesis_head, reject_member_bytes, room, Device};
use crate::frame::{child_hash, decode, verify_strict_bytes, Frame, MemberSig, HEADER_LEN, VERSION};
use crate::map::{
    canonical_pending, canonical_state_bytes, evolve_factor0, fingerprint, kappa, rule_index, wrap,
    Agent, Rule, RuleSet, State, N,
};
use crate::pad::{export_research_sample, pad, recover_without_state, xor_with_pad};
use crate::safety::safety_number;
use crate::skew::{
    admits, bucket_sums, buckets_cancel, cancelling_length_89, collision_0x05_pair, live_skew,
};
use crate::transcript::transcript;
use crate::{ApplyOutcome, Error, Mailbox, RecordingRelay};

const CONV: [u8; 16] = [9u8; 16];

struct ByteRng(u8);

impl RngCore for ByteRng {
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
        for byte in dest {
            *byte = self.0;
        }
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for ByteRng {}

fn trio() -> Vec<Device> {
    room(3, State::crafted(), CONV).unwrap()
}

fn certify_from(devices: &mut [Device], proposer: usize, plain: &[u8]) -> Vec<u8> {
    let mut frame = devices[proposer].propose(plain).expect("propose");
    for (index, device) in devices.iter_mut().enumerate() {
        if index == proposer {
            continue;
        }
        frame = device.co_sign(&frame).expect("co_sign");
    }
    frame
}

fn certify(devices: &mut [Device], plain: &[u8]) -> Vec<u8> {
    certify_from(devices, 0, plain)
}

fn apply_all(devices: &mut [Device], frame: &[u8]) {
    for device in devices.iter_mut() {
        assert_eq!(device.apply_frame(frame), ApplyOutcome::Applied);
    }
}

fn chunk(seq: u32, count: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(9 + payload.len());
    out.push(0x05);
    out.extend_from_slice(&seq.to_be_bytes());
    out.extend_from_slice(&count.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn add_group_order(sig: &mut [u8; 64]) {
    // Little-endian order of the ed25519 subgroup. S + L is the same scalar
    // and is outside the canonical range.
    const L: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x10,
    ];
    let mut carry = 0u16;
    for i in 0..32 {
        let sum = u16::from(sig[32 + i]) + u16::from(L[i]) + carry;
        sig[32 + i] = sum as u8;
        carry = sum >> 8;
    }
    assert_eq!(carry, 0);
}

fn signed_frame(devices: &[Device], counter: u64, plain: &[u8], who: &[usize]) -> Vec<u8> {
    let stream = pad(devices[0].test_state(), plain.len());
    let ciphertext = xor_with_pad(plain, stream.as_slice());
    let hash = child_hash(
        VERSION,
        &CONV,
        &devices[0].head(),
        counter,
        &ciphertext,
        &devices[0].member_pubs(),
    );
    let signatures = who
        .iter()
        .map(|index| MemberSig {
            index: *index as u16,
            signature: devices[*index].test_sign(&hash),
        })
        .collect();
    Frame {
        version: VERSION,
        conv: CONV,
        parent: devices[0].head(),
        counter,
        ciphertext,
        signatures,
    }
    .encode()
    .unwrap()
}

#[test]
fn live_skew_is_byte_fold_then_e0() {
    let mut devices = trio();
    let before = devices[0].test_state().clone();
    let plain = b"\x01hi";
    let frame = certify(&mut devices, plain);
    apply_all(&mut devices, &frame);
    let mut expected = before.clone();
    live_skew(&mut expected, 0, plain);
    assert_eq!(
        fingerprint(devices[0].test_state()),
        fingerprint(&expected)
    );
    let mut factor0 = before.clone();
    evolve_factor0(&mut factor0);
    assert_ne!(fingerprint(&factor0), fingerprint(&expected));
    let mut sine = before.clone();
    for agent in sine.agents.iter_mut() {
        let bump = (32.0 * (f64::from(agent.level) * 1.0).sin()).floor() as i32;
        agent.level = wrap(i32::from(agent.level) + bump);
    }
    evolve_factor0(&mut sine);
    assert_ne!(fingerprint(&sine), fingerprint(&expected));
    let mut phi = before.clone();
    let factor = Sha256::digest(b"keymorph-factor-v1");
    phi.agents[0].level = wrap(i32::from(phi.agents[0].level) + i32::from(factor[0]));
    evolve_factor0(&mut phi);
    assert_ne!(fingerprint(&phi), fingerprint(&expected));
}

#[test]
fn evolve_path_has_no_f64_sin() {
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    for entry in std::fs::read_dir(src).unwrap() {
        let path = entry.unwrap().path();
        if path.file_name().and_then(|n| n.to_str()) == Some("review_tests.rs") {
            continue;
        }
        if path.extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(
            !text.contains("sin("),
            "{} calls a floating-point sine",
            path.display()
        );
    }
}

#[test]
fn rule_index_is_level_plus_128() {
    assert_eq!(rule_index(-1), 127);
    assert_eq!(rule_index(-128), 0);
    assert_eq!(rule_index(0), 128);
    assert_eq!(u8::from(-1i8 as u8), 255);
    let mut state = State::crafted();
    state.agents[0].level = -1;
    state.agents[0].rules[127].self_impact = 7;
    state.agents[0].rules[255].self_impact = 3;
    evolve_factor0(&mut state);
    assert_eq!(state.agents[0].level, 6);
}

#[test]
fn version_byte_cannot_split_honest_members() {
    let mut devices = trio();
    let frame = certify(&mut devices, b"\x01hi");
    let mut flipped = frame.clone();
    flipped[0] = 2;
    let mut left = devices.iter().map(|d| d.restarted()).collect::<Vec<_>>();
    let mut right = devices.iter().map(|d| d.restarted()).collect::<Vec<_>>();
    let mut withheld = devices.iter().map(|d| d.restarted()).collect::<Vec<_>>();
    for device in &mut left {
        assert_eq!(device.apply_frame(&frame), ApplyOutcome::Applied);
        assert_eq!(device.apply_frame(&flipped), ApplyOutcome::Unchanged);
    }
    for device in &mut right {
        assert_eq!(device.apply_frame(&flipped), ApplyOutcome::Unchanged);
        assert_eq!(device.apply_frame(&frame), ApplyOutcome::Applied);
    }
    assert_eq!(left[0].head(), right[0].head());
    assert_eq!(left[0].counter(), right[0].counter());
    assert_eq!(
        left[0].state_fingerprint().unwrap(),
        right[0].state_fingerprint().unwrap()
    );
    let parent = withheld[0].head();
    for device in &mut withheld {
        assert_eq!(device.apply_frame(&flipped), ApplyOutcome::Unchanged);
        assert_eq!(device.head(), parent);
    }
    assert_ne!(withheld[0].head(), left[0].head());
}

#[test]
fn permuted_certificate_same_successor() {
    let mut devices = trio();
    let frame = certify(&mut devices, b"\x01hi");
    let swapped = swap_outer_signatures(&frame);
    assert_ne!(frame, swapped);
    let mut left = devices.iter().map(|d| d.restarted()).collect::<Vec<_>>();
    let mut right = devices.iter().map(|d| d.restarted()).collect::<Vec<_>>();
    apply_all(&mut left, &frame);
    apply_all(&mut right, &swapped);
    assert_eq!(left[0].head(), right[0].head());
    assert_eq!(left[0].counter(), right[0].counter());
    assert_eq!(left[0].holder(), right[0].holder());
    assert_eq!(
        left[0].state_fingerprint().unwrap(),
        right[0].state_fingerprint().unwrap()
    );
}

fn swap_outer_signatures(frame: &[u8]) -> Vec<u8> {
    let mut out = frame.to_vec();
    let body = u32::from_be_bytes(out[57..61].try_into().unwrap()) as usize;
    let count_at = HEADER_LEN + body;
    let count = u16::from_be_bytes(out[count_at..count_at + 2].try_into().unwrap()) as usize;
    let start = count_at + 2;
    let width = 66;
    assert!(count >= 2);
    let last = start + (count - 1) * width;
    let saved = out[start..start + width].to_vec();
    out.copy_within(last..last + width, start);
    out[last..last + width].copy_from_slice(&saved);
    out
}

#[test]
fn wrong_counter_does_not_apply() {
    let mut devices = trio();
    let before = devices[0].state_fingerprint().unwrap();
    let bad = signed_frame(&devices, 1, b"\x01yo", &[0, 1, 2]);
    assert_eq!(devices[0].apply_frame(&bad), ApplyOutcome::Unchanged);
    assert_eq!(devices[0].counter(), 0);
    assert_eq!(devices[0].state_fingerprint().unwrap(), before);
}

#[test]
fn counter_advances_from_local_by_one() {
    let mut devices = trio();
    let bad = signed_frame(&devices, 1, b"\x01yo", &[0, 1, 2]);
    assert_eq!(devices[0].apply_frame(&bad), ApplyOutcome::Unchanged);
    assert_ne!(devices[0].counter(), 2);
    let frame = certify(&mut devices, b"\x01hi");
    apply_all(&mut devices, &frame);
    assert_eq!(devices[0].counter(), 1);
}

#[test]
fn sign_accepts_iff_apply_accepts() {
    let bad = [
        &b""[..],
        &b"\x01"[..],
        &[0x01, 0xff][..],
        &[0x02, 0x00][..],
        &[0x02, 0x00, 0x09][..],
        &[0x03, 0x00][..],
        &[0x06][..],
        &cancelling_length_89(0)[..],
    ];
    for plain in bad {
        let mut devices = trio();
        let before = devices[0].state_fingerprint().unwrap();
        assert!(devices[0].propose(plain).is_err());
        assert!(devices[0].store_is_empty());
        if !plain.is_empty() && plain.len() <= 32 {
            let forced = signed_frame(&devices, 0, plain, &[0, 1, 2]);
            assert_eq!(devices[0].apply_frame(&forced), ApplyOutcome::Unchanged);
            assert_eq!(devices[0].state_fingerprint().unwrap(), before);
        }
    }
    let mut devices = trio();
    let plain = b"\x01ok";
    let frame = certify(&mut devices, plain);
    apply_all(&mut devices, &frame);
    assert_eq!(devices[0].counter(), 1);
}

#[test]
fn skew_uses_raw_plaintext_bytes() {
    let mut raw = State::crafted();
    let mut composed = raw.clone();
    live_skew(&mut raw, 0, &[0x01, b'e', 0xcc, 0x81]);
    live_skew(&mut composed, 0, &[0x01, 0xc3, 0xa9]);
    assert_ne!(fingerprint(&raw), fingerprint(&composed));
    assert!(admits(0, &[0x01, b'e', 0xcc, 0x81], 3).is_ok());
    assert!(admits(0, &[0x01, 0xc3, 0xa9], 3).is_ok());
}

#[test]
fn yield_out_of_range_noop() {
    let mut devices = trio();
    let before = devices[0].head();
    assert!(devices[0].propose(&[0x02, 0x00, 0x09]).is_err());
    assert_eq!(devices[0].head(), before);
    assert_eq!(devices[0].counter(), 0);
}

#[test]
fn acquire_while_holder_set_noop() {
    let mut devices = trio();
    let before = devices[0].head();
    assert!(devices[0].holder().is_some());
    assert!(devices[0].propose(&[0x03]).is_err());
    assert_eq!(devices[0].head(), before);
}

#[test]
fn acquire_from_ineligible_noop() {
    let mut devices = trio();
    let frame = certify(&mut devices, &[0x02, 0xff, 0xff]);
    apply_all(&mut devices, &frame);
    assert_eq!(devices[0].holder(), None);
    let eligible = eligible_member(&devices[0].head(), 3).unwrap();
    let ineligible = (0..3).find(|index| *index != eligible).unwrap();
    let before = devices[ineligible].head();
    assert!(devices[ineligible].propose(&[0x03]).is_err());
    assert_eq!(devices[ineligible].head(), before);
    assert_eq!(devices[ineligible].counter(), 1);
    let acquired = certify_from(&mut devices, eligible, &[0x03]);
    apply_all(&mut devices, &acquired);
    assert_eq!(devices[0].holder(), Some(eligible as u16));
}

#[test]
fn chunk_0x05_allows_split_utf8() {
    let plain = chunk(0, 1, &[0xc3]);
    assert!(std::str::from_utf8(&plain[9..]).is_err());
    assert!(admits(0, &plain, 3).is_ok());
    let mut devices = trio();
    assert!(devices[0].propose(&plain).is_ok());
}

#[test]
fn chunk_display_is_a_function_of_the_log() {
    let first = chunk(0, 2, b"AA");
    let text = b"\x01hi".to_vec();
    let second = chunk(0, 2, b"BB");
    let log = [first, text, second];
    let shown = transcript(&log);
    assert_eq!(shown, "P:2:0:4141\nT:hi\nP:2:0:4242\n");
    assert_eq!(transcript(&log), transcript(&log));
}

#[test]
fn absent_pending_sum_is_ignored() {
    let mut dirty = State::crafted();
    let mut clean = dirty.clone();
    dirty.agents[0].pending_present[0] = 0;
    dirty.agents[0].pending_sum[0] = 0x7fff_ffff;
    clean.agents[0].pending_present[0] = 0;
    clean.agents[0].pending_sum[0] = 0;
    evolve_factor0(&mut dirty);
    evolve_factor0(&mut clean);
    assert_eq!(fingerprint(&dirty), fingerprint(&clean));
}

#[test]
fn zero_sum_slot_has_one_encoding() {
    assert_eq!(canonical_pending(0, 0), (0, 0));
    assert_eq!(canonical_pending(0, 0x7fff_ffff), (0, 0));
    assert_eq!(canonical_pending(1, 0), (0, 0));
    let mut present = State::crafted();
    let mut absent = present.clone();
    present.agents[0].pending_present[2] = 1;
    present.agents[0].pending_sum[2] = 0;
    absent.agents[0].pending_present[2] = 0;
    absent.agents[0].pending_sum[2] = 0x7fff_ffff;
    let pubs = [[7u8; 32]];
    let ids = [[8u8; 16]];
    assert_eq!(
        safety_number(1, &CONV, 0, &pubs, &ids, &present),
        safety_number(1, &CONV, 0, &pubs, &ids, &absent)
    );
}

#[test]
fn eligible_member_vector() {
    let mut head = [0u8; 32];
    let digest = Sha256::digest(head);
    assert_eq!(
        eligible_member(&head, 3).unwrap(),
        usize::from(digest[0]) % 3
    );
    assert!(eligible_member(&head, 0).is_err());
    let mut found = false;
    for byte in 0..=255 {
        head[0] = byte;
        let digest = Sha256::digest(head);
        if usize::from(digest[0]) % 3 != usize::from(head[0]) % 3 {
            assert_eq!(
                eligible_member(&head, 3).unwrap(),
                usize::from(digest[0]) % 3
            );
            assert_ne!(eligible_member(&head, 3).unwrap(), usize::from(head[0]) % 3);
            found = true;
            break;
        }
    }
    assert!(found);
}

#[test]
fn crash_after_release_before_durable_persist_signs_one_hash() {
    let mut devices = trio();
    devices[0].fail_next_commit();
    assert!(devices[0].propose(b"\x01one").is_err());
    assert!(devices[0].store_is_empty());
    devices[0].allow_commit();
    let first = devices[0].propose(b"\x01one").unwrap();
    let child = devices[0].signed_child().unwrap();
    let mut restarted = devices[0].restarted();
    assert!(restarted.propose(b"\x01two").is_err());
    assert_eq!(restarted.signed_child(), Some(child));
    let retry = restarted.propose(b"\x01one").unwrap();
    assert_eq!(retry, first);
}

#[test]
fn pad_is_definition_7() {
    let state = State::crafted();
    let before = fingerprint(&state);
    let block = kappa(&state);
    assert_eq!(pad(&state, 32).as_slice(), &block);
    let mut stepped = state.clone();
    evolve_factor0(&mut stepped);
    let next = kappa(&stepped);
    assert_eq!(pad(&state, 33).as_slice()[32], next[0]);
    let mut expect = Vec::from(block);
    expect.extend_from_slice(&next);
    assert_eq!(pad(&state, 64).as_slice(), expect.as_slice());
    assert_eq!(fingerprint(&state), before);
    let java = include_bytes!("../tests/fixtures/km-java-state.bin");
    assert_eq!(&java[..4], b"KMJ1");
    let mut off = 4usize;
    let mut live = read_java_state(java, &mut off);
    let after = read_java_state(java, &mut off);
    let count = u16::from_be_bytes([java[off], java[off + 1]]);
    off += 2;
    assert_eq!(count, 4);
    let mut kappas = Vec::new();
    for _ in 0..4 {
        kappas.push(java[off..off + 32].to_vec());
        off += 32;
    }
    assert_eq!(pad(&live, 32).as_slice(), kappas[0].as_slice());
    assert_eq!(pad(&live, 33).as_slice()[32], kappas[1][0]);
    let mut joined = kappas[0].clone();
    joined.extend_from_slice(&kappas[1]);
    assert_eq!(pad(&live, 64).as_slice(), joined.as_slice());
    for _ in 0..3 {
        evolve_factor0(&mut live);
    }
    assert_eq!(live, after);
    assert_eq!(kappa(&live).as_slice(), kappas[3].as_slice());
    let manifest = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml"),
    )
    .unwrap();
    let lower = manifest.to_ascii_lowercase();
    assert!(!lower.contains("chacha"));
    assert!(!lower.contains("aes"));
    assert!(!lower.contains("hkdf"));
}

fn read_java_state(data: &[u8], off: &mut usize) -> State {
    let mut agents = Vec::with_capacity(N);
    for _ in 0..N {
        let level = data[*off] as i8;
        *off += 1;
        let mut pending_present = [0u8; 5];
        let mut pending_sum = [0i32; 5];
        for slot in 0..5 {
            pending_present[slot] = data[*off];
            *off += 1;
            let mut raw = [0u8; 4];
            raw.copy_from_slice(&data[*off..*off + 4]);
            pending_sum[slot] = i32::from_be_bytes(raw);
            *off += 4;
        }
        let mut rules = Vec::with_capacity(256);
        for _level in 0..256 {
            let self_impact = data[*off] as i8;
            *off += 1;
            let mut set = [Rule {
                destination: 0,
                impact: 0,
                delay: 0,
            }; N];
            for rule in &mut set {
                rule.destination = data[*off];
                *off += 1;
                rule.impact = data[*off] as i8;
                *off += 1;
                rule.delay = data[*off];
                *off += 1;
            }
            rules.push(RuleSet {
                self_impact,
                rules: set,
            });
        }
        agents.push(Agent {
            level,
            pending_present,
            pending_sum,
            rules,
        });
    }
    State { agents }
}

#[test]
fn integers_are_big_endian() {
    let mut devices = trio();
    let first = certify(&mut devices, b"\x01hi");
    apply_all(&mut devices, &first);
    let frame = devices[0].propose(&[0x02, 0x00, 0x01]).unwrap();
    assert_eq!(&frame[49..57], &1u64.to_be_bytes());
    let decoded = decode(&frame, 3).unwrap();
    assert_eq!(decoded.counter, 1);
    let stream = pad(devices[0].test_state(), 3);
    let plain = xor_with_pad(&decoded.ciphertext, stream.as_slice());
    assert_eq!(plain, [0x02, 0x00, 0x01]);
    let sums = bucket_sums(1, &plain);
    assert_eq!(sums[7], 1);
    assert_eq!(sums[0], 0);
    let hash = decoded.child_hash(&devices[0].member_pubs());
    assert!(verify_strict_bytes(
        &devices[0].test_members()[0],
        &hash,
        &decoded.signatures[0].signature
    ));
    let mut little = Sha256::new();
    little.update(b"keymorph-child-v1");
    little.update([VERSION]);
    little.update(CONV);
    little.update(decoded.parent);
    little.update(1u64.to_le_bytes());
    little.update(&decoded.ciphertext);
    for (index, key) in devices[0].member_pubs().iter().enumerate() {
        little.update((index as u16).to_be_bytes());
        little.update(key);
    }
    let mut le_hash = [0u8; 32];
    le_hash.copy_from_slice(&little.finalize());
    assert!(!verify_strict_bytes(
        &devices[0].test_members()[0],
        &le_hash,
        &decoded.signatures[0].signature
    ));
}

#[test]
fn clock_does_not_move_head() {
    let mut devices = trio();
    let head = devices[0].head();
    let fp = devices[0].state_fingerprint().unwrap();
    devices[0].observe_clock(1_700_000_000_000);
    assert_eq!(devices[0].head(), head);
    assert_eq!(devices[0].counter(), 0);
    assert_eq!(devices[0].holder(), Some(0));
    assert_eq!(devices[0].state_fingerprint().unwrap(), fp);
}

#[test]
fn no_ack_input_changes_state() {
    let mut devices = trio();
    let head = devices[0].head();
    let fp = devices[0].state_fingerprint().unwrap();
    devices[0].observe_ack(b"ack");
    assert_eq!(devices[0].head(), head);
    assert_eq!(devices[0].counter(), 0);
    assert_eq!(devices[0].holder(), Some(0));
    assert_eq!(devices[0].state_fingerprint().unwrap(), fp);
}

#[test]
fn subset_quorum_applies_neither_hash() {
    let mut devices = trio();
    let left = devices[0].malicious_ciphertext(b"\x01one").unwrap();
    let right = devices[0].malicious_ciphertext(b"\x01two").unwrap();
    let left_partial = devices[1].co_sign(&left).unwrap();
    assert!(devices[1].co_sign(&right).is_err());
    let right_partial = devices[2].co_sign(&right).unwrap();
    assert!(devices[2].co_sign(&left).is_err());
    let fp = devices[0].state_fingerprint().unwrap();
    for device in &mut devices {
        assert_eq!(device.apply_frame(&left_partial), ApplyOutcome::Unchanged);
        assert_eq!(device.apply_frame(&right_partial), ApplyOutcome::Unchanged);
        assert_eq!(device.state_fingerprint().unwrap(), fp);
        assert_eq!(device.head(), genesis_head(&CONV));
        assert_eq!(device.counter(), 0);
    }
}

#[test]
fn silence_does_not_fork() {
    let mut devices = trio();
    let proposal = devices[0].propose(b"\x01hi").unwrap();
    let fp = devices[0].state_fingerprint().unwrap();
    for device in &mut devices {
        assert_eq!(device.apply_frame(&proposal), ApplyOutcome::Unchanged);
        assert_eq!(device.state_fingerprint().unwrap(), fp);
        assert_eq!(device.counter(), 0);
    }
}

#[test]
fn next_pad_requires_plaintext() {
    let state = State::crafted();
    let plain = b"\x01hi";
    let mut skewed = state.clone();
    live_skew(&mut skewed, 0, plain);
    let mut zeroed = state.clone();
    live_skew(&mut zeroed, 0, &vec![0u8; plain.len()]);
    let mut factor0 = state.clone();
    evolve_factor0(&mut factor0);
    let next = pad(&skewed, 32);
    assert_ne!(next.as_slice(), pad(&factor0, 32).as_slice());
    assert_ne!(next.as_slice(), pad(&zeroed, 32).as_slice());
    let walk = pad(&state, plain.len() + 32);
    assert_ne!(next.as_slice(), &walk.as_slice()[plain.len()..]);
}

#[test]
fn known_plaintext_pad_equals_levels() {
    let state = State::crafted();
    let plain = b"\x01hi";
    let stream = pad(&state, plain.len());
    let ciphertext = xor_with_pad(plain, stream.as_slice());
    let recovered = xor_with_pad(&ciphertext, stream.as_slice());
    assert_eq!(recovered, plain);
    assert_eq!(stream.as_slice(), &kappa(&state)[..plain.len()]);
}

#[test]
fn same_buckets_same_successor() {
    let (left, right) = collision_0x05_pair();
    assert_ne!(left, right);
    assert_eq!(bucket_sums(7, &left), bucket_sums(7, &right));
    let mut a = State::crafted();
    let mut b = a.clone();
    live_skew(&mut a, 7, &left);
    live_skew(&mut b, 7, &right);
    assert_eq!(fingerprint(&a), fingerprint(&b));
    assert!(admits(7, &left, 3).is_err());
    assert!(admits(7, &right, 3).is_err());
    let short = b"\x01a".to_vec();
    let mut extended = short.clone();
    extended.push(0);
    assert!(admits(0, &short, 3).is_ok());
    assert_eq!(admits(0, &extended, 3), Err(Error::Cancelling));
    assert_eq!(bucket_sums(0, &short), bucket_sums(0, &extended));
}

#[test]
fn one_bucket_change_changes_successor() {
    let (left, _) = collision_0x05_pair();
    let mut changed = left.clone();
    changed[9 + 20] = changed[9 + 20].wrapping_add(1);
    assert_ne!(bucket_sums(7, &left), bucket_sums(7, &changed));
    let mut a = State::crafted();
    let mut b = a.clone();
    live_skew(&mut a, 7, &left);
    live_skew(&mut b, 7, &changed);
    assert_ne!(fingerprint(&a), fingerprint(&b));
}

#[test]
fn cancelling_plaintext_does_not_reuse_clone_keystream() {
    for n in [0u64, 1, 1u64 << 32, u64::MAX] {
        let plain = cancelling_length_89(n);
        assert_eq!(plain.len(), 89);
        assert!(buckets_cancel(n, &plain));
        assert!(admits(n, &plain, 3).is_err());
        let mut devices = trio();
        let before = devices[0].state_fingerprint().unwrap();
        assert!(devices[0].propose(&plain).is_err());
        assert_eq!(devices[0].state_fingerprint().unwrap(), before);
        assert_eq!(devices[0].counter(), 0);
        assert!(devices[0].store_is_empty());
    }
}

#[test]
fn sequential_pads_are_disjoint() {
    let fixture = cancelling_length_89(0);
    assert!(buckets_cancel(0, &fixture));
    assert!(admits(0, &fixture, 3).is_err());
    let first = b"\x01ab";
    let second = b"\x01cd";
    let state = State::crafted();
    let walk = pad(&state, first.len() + second.len());
    let mut skewed = state.clone();
    live_skew(&mut skewed, 0, first);
    let next = pad(&skewed, second.len());
    assert_ne!(next.as_slice(), &walk.as_slice()[first.len()..first.len() + second.len()]);
}

#[test]
fn partial_certificate_does_not_apply() {
    let devices = trio();
    let before = devices[0].state_fingerprint().unwrap();
    let cases = [
        signed_frame(&devices, 0, b"\x01hi", &[0]),
        signed_frame(&devices, 0, b"\x01hi", &[0, 1]),
        duplicate_indices(&devices, b"\x01hi"),
        zero_signature(&devices, b"\x01hi"),
        high_index(&devices, b"\x01hi"),
        wrong_hash_signature(&devices, b"\x01hi"),
        noncanonical_frame(&devices, b"\x01hi"),
    ];
    for frame in cases {
        let mut fresh = devices.iter().map(|d| d.restarted()).collect::<Vec<_>>();
        assert_eq!(fresh[0].apply_frame(&frame), ApplyOutcome::Unchanged);
        assert_eq!(fresh[0].state_fingerprint().unwrap(), before);
        assert_eq!(fresh[0].counter(), 0);
        assert!(!fresh[0].is_destroyed());
    }
}

#[test]
fn partial_destroy_does_not_wipe() {
    let devices = trio();
    let before = devices[0].state_fingerprint().unwrap();
    let frame = signed_frame(&devices, 0, &[0x04], &[0]);
    let mut fresh = devices[0].restarted();
    assert_eq!(fresh.apply_frame(&frame), ApplyOutcome::Unchanged);
    assert!(!fresh.is_destroyed());
    assert_eq!(fresh.state_fingerprint().unwrap(), before);
    assert!(fresh.message_rows().is_ok());
    assert!(fresh.identity_public().is_ok());
}

fn duplicate_indices(devices: &[Device], plain: &[u8]) -> Vec<u8> {
    let stream = pad(devices[0].test_state(), plain.len());
    let ciphertext = xor_with_pad(plain, stream.as_slice());
    let hash = child_hash(
        VERSION,
        &CONV,
        &devices[0].head(),
        0,
        &ciphertext,
        &devices[0].member_pubs(),
    );
    let sig0 = devices[0].test_sign(&hash);
    let sig1 = devices[1].test_sign(&hash);
    Frame {
        version: VERSION,
        conv: CONV,
        parent: devices[0].head(),
        counter: 0,
        ciphertext,
        signatures: vec![
            MemberSig { index: 0, signature: sig0 },
            MemberSig { index: 0, signature: sig0 },
            MemberSig { index: 1, signature: sig1 },
        ],
    }
    .encode()
    .unwrap()
}

fn zero_signature(devices: &[Device], plain: &[u8]) -> Vec<u8> {
    let mut frame = signed_frame(devices, 0, plain, &[0, 1, 2]);
    let decoded = decode(&frame, 3).unwrap();
    let body = decoded.ciphertext.len();
    let start = HEADER_LEN + body + 2;
    for byte in &mut frame[start + 2..start + 66] {
        *byte = 0;
    }
    frame
}

fn high_index(devices: &[Device], plain: &[u8]) -> Vec<u8> {
    let stream = pad(devices[0].test_state(), plain.len());
    let ciphertext = xor_with_pad(plain, stream.as_slice());
    let hash = child_hash(
        VERSION,
        &CONV,
        &devices[0].head(),
        0,
        &ciphertext,
        &devices[0].member_pubs(),
    );
    Frame {
        version: VERSION,
        conv: CONV,
        parent: devices[0].head(),
        counter: 0,
        ciphertext,
        signatures: vec![
            MemberSig { index: 0, signature: devices[0].test_sign(&hash) },
            MemberSig { index: 1, signature: devices[1].test_sign(&hash) },
            MemberSig { index: 3, signature: devices[2].test_sign(&hash) },
        ],
    }
    .encode()
    .unwrap()
}

fn wrong_hash_signature(devices: &[Device], plain: &[u8]) -> Vec<u8> {
    let mut bytes = signed_frame(devices, 0, plain, &[0, 1, 2]);
    let decoded = decode(&bytes, 3).unwrap();
    let mut other = [0u8; 32];
    other[0] = 1;
    let start = HEADER_LEN + decoded.ciphertext.len() + 2;
    let forged = devices[2].test_sign(&other);
    let at = start + 2 * 66;
    bytes[at + 2..at + 66].copy_from_slice(&forged);
    bytes
}

fn noncanonical_frame(devices: &[Device], plain: &[u8]) -> Vec<u8> {
    let mut bytes = signed_frame(devices, 0, plain, &[0, 1, 2]);
    let decoded = decode(&bytes, 3).unwrap();
    let start = HEADER_LEN + decoded.ciphertext.len() + 2 + 2 * 66;
    let mut sig = [0u8; 64];
    sig.copy_from_slice(&bytes[start + 2..start + 66]);
    add_group_order(&mut sig);
    bytes[start + 2..start + 66].copy_from_slice(&sig);
    bytes
}

#[test]
fn noncanonical_s_does_not_apply() {
    let mut devices = trio();
    let before = devices[0].state_fingerprint().unwrap();
    let frame = noncanonical_frame(&devices, b"\x01hi");
    assert_eq!(devices[0].apply_frame(&frame), ApplyOutcome::Unchanged);
    assert_eq!(devices[0].state_fingerprint().unwrap(), before);
}

#[test]
fn verifier_is_strict() {
    let devices = trio();
    let frame = noncanonical_frame(&devices, b"\x01hi");
    let decoded = decode(&frame, 3).unwrap();
    let hash = decoded.child_hash(&devices[0].member_pubs());
    let sig = decoded
        .signatures
        .iter()
        .find(|sig| sig.index == 2)
        .unwrap();
    assert!(!verify_strict_bytes(
        &devices[0].test_members()[2],
        &hash,
        &sig.signature
    ));
    if let Ok(parsed) = Signature::from_slice(&sig.signature) {
        assert!(devices[0].test_members()[2]
            .verify_strict(&hash, &parsed)
            .is_err());
    }
}

#[test]
fn duplicate_member_key_rejected() {
    let mut rng = ByteRng(4);
    let key = SigningKey::generate(&mut rng);
    let err = Device::bootstrap(
        State::crafted(),
        CONV,
        0,
        vec![key.clone(), key],
        vec![[1u8; 16], [2u8; 16]],
        &mut rng,
    )
    .unwrap_err();
    assert_eq!(err, Error::DuplicateKey);
}

#[test]
fn identity_public_key_rejected() {
    assert_eq!(reject_member_bytes(&[0u8; 32]), Err(Error::ZeroKey));
}

#[test]
fn signed_message_is_exactly_the_child_hash() {
    let mut devices = trio();
    let plain = b"\x01hi";
    let proposal = devices[0].propose(plain).unwrap();
    let decoded = decode(&proposal, 3).unwrap();
    let pubs = devices[0].member_pubs();
    let hash = decoded.child_hash(&pubs);
    let mut manual = Sha256::new();
    manual.update(b"keymorph-child-v1");
    manual.update([VERSION]);
    manual.update(CONV);
    manual.update(decoded.parent);
    manual.update(decoded.counter.to_be_bytes());
    manual.update(&decoded.ciphertext);
    for (index, key) in pubs.iter().enumerate() {
        manual.update((index as u16).to_be_bytes());
        manual.update(key);
    }
    let mut expect = [0u8; 32];
    expect.copy_from_slice(&manual.finalize());
    assert_eq!(hash, expect);
    assert!(verify_strict_bytes(
        &devices[0].test_members()[0],
        &hash,
        &decoded.signatures[0].signature
    ));
    let mut old = Sha256::new();
    old.update(b"keymorph-child-v1");
    old.update(CONV);
    old.update(decoded.parent);
    old.update(decoded.counter.to_be_bytes());
    old.update(&decoded.ciphertext);
    let mut old_hash = [0u8; 32];
    old_hash.copy_from_slice(&old.finalize());
    assert!(!verify_strict_bytes(
        &devices[0].test_members()[0],
        &old_hash,
        &decoded.signatures[0].signature
    ));
    let prehash = Sha256::digest(hash);
    let mut pre = [0u8; 32];
    pre.copy_from_slice(&prehash);
    let signed_prehash = devices[0].test_sign(&pre);
    assert!(!verify_strict_bytes(
        &devices[0].test_members()[0],
        &hash,
        &signed_prehash
    ));
    let mut raw_hasher = Sha256::new();
    raw_hasher.update(&proposal);
    let mut raw = [0u8; 32];
    raw.copy_from_slice(&raw_hasher.finalize());
    let signed_frame = devices[0].test_sign(&raw);
    assert!(!verify_strict_bytes(
        &devices[0].test_members()[0],
        &hash,
        &signed_frame
    ));
    let mismatched = Frame {
        signatures: vec![MemberSig {
            index: 0,
            signature: signed_prehash,
        }],
        ..decoded
    }
    .encode()
    .unwrap();
    assert_eq!(devices[0].apply_frame(&mismatched), ApplyOutcome::Unchanged);
}

#[test]
fn copied_signature_list_cannot_replace_a_proposal() {
    let mut devices = trio();
    let partial = devices[0].propose(b"\x01hi").unwrap();
    let members = devices[0].test_members().to_vec();
    let mut mailbox = Mailbox::new();
    mailbox.submit(&partial, &members, 0).unwrap();

    let decoded = decode(&partial, 3).unwrap();
    let copied = decoded.signatures[0].signature;
    let poisoned = Frame {
        signatures: vec![
            MemberSig { index: 0, signature: copied },
            MemberSig { index: 1, signature: copied },
            MemberSig { index: 2, signature: copied },
        ],
        ..decoded
    }
    .encode()
    .unwrap();
    assert_eq!(mailbox.submit(&poisoned, &members, 0), Err(Error::Signature));
    assert_eq!(mailbox.frames().next().unwrap(), partial.as_slice());
    assert_eq!(devices[1].apply_frame(&poisoned), ApplyOutcome::Unchanged);
    assert_eq!(devices[1].counter(), 0);

    let resigned = devices[1].co_sign(&poisoned).unwrap();
    let again = decode(&resigned, 3).unwrap();
    let hash = again.child_hash(&devices[0].member_pubs());
    let own = again.signatures.iter().find(|sig| sig.index == 1).unwrap();
    assert_ne!(own.signature, copied);
    assert!(verify_strict_bytes(&members[1], &hash, &own.signature));

    let honest = devices[1].co_sign(&partial).unwrap();
    mailbox.submit(&honest, &members, 0).unwrap();
    assert_eq!(mailbox.frames().next().unwrap(), honest.as_slice());
}

#[test]
fn rejected_fold_does_not_become_the_chain_pad() {
    let state = State::crafted();
    let plain = cancelling_length_89(0);
    let walk = pad(&state, 89);
    let mut folded = state.clone();
    live_skew(&mut folded, 0, &plain);
    let mut factor0 = state.clone();
    evolve_factor0(&mut factor0);
    assert_eq!(fingerprint(&folded), fingerprint(&factor0));
    let reused = pad(&folded, 57);
    assert_eq!(reused.as_slice(), &walk.as_slice()[32..89]);

    let (left, right) = collision_0x05_pair();
    let mut a = state.clone();
    let mut b = state.clone();
    live_skew(&mut a, 7, &left);
    live_skew(&mut b, 7, &right);
    assert_eq!(fingerprint(&a), fingerprint(&b));
    assert_eq!(pad(&a, 32).as_slice(), pad(&b, 32).as_slice());

    let mut devices = trio();
    assert!(devices[0].propose(&plain).is_err());
    assert!(devices[0].propose(&left).is_err());
    assert!(devices[0].propose(&right).is_err());
    assert_eq!(devices[0].counter(), 0);
    assert!(devices[0].store_is_empty());
    let chain_pad = pad(devices[0].test_state(), 57);
    assert_ne!(chain_pad.as_slice(), reused.as_slice());
}

#[test]
fn two_pre_skew_ciphertexts_are_independent() {
    let mut devices = trio();
    let first_plain = b"\x01one";
    let second_plain = b"\x01two";
    let first = devices[0].propose(first_plain).unwrap();
    assert!(devices[0].propose(second_plain).is_err());
    let second = devices[0].malicious_ciphertext(second_plain).unwrap();
    let mut mailbox = Mailbox::new();
    devices[0].release_to(&mut mailbox, &first).unwrap();
    assert!(devices[0].release_to(&mut mailbox, &second).is_err());
    assert!(mailbox
        .submit(&second, devices[0].test_members(), 0)
        .is_err());
    assert_eq!(mailbox.len(), 1);
    let stored: Vec<&[u8]> = mailbox.frames().collect();
    assert_eq!(stored.len(), 1);
    let decoded = decode(stored[0], 3).unwrap();
    let other = decode(&second, 3).unwrap();
    assert_ne!(decoded.ciphertext, other.ciphertext);
    // If both blobs had been released, their XOR would equal the plaintext XOR.
    // The mailbox holds one blob, so that cancellation is not available.
    let stream = pad(devices[0].test_state(), first_plain.len());
    let c = xor_with_pad(first_plain, stream.as_slice());
    let c2 = xor_with_pad(second_plain, stream.as_slice());
    let mut cx = c.clone();
    for (slot, byte) in cx.iter_mut().zip(c2.iter()) {
        *slot ^= byte;
    }
    let mut px = first_plain.to_vec();
    for (slot, byte) in px.iter_mut().zip(second_plain.iter()) {
        *slot ^= byte;
    }
    assert_eq!(cx, px);
}

#[test]
fn front_run_collects_no_honest_signature() {
    let mut devices = trio();
    let forged = devices[1].malicious_ciphertext(b"\x01no").unwrap();
    assert!(devices[0].co_sign(&forged).is_err());
    assert!(devices[2].co_sign(&forged).is_err());
    assert!(devices[2].store_is_empty());
    let mut mailbox = Mailbox::new();
    assert!(devices[0].release_to(&mut mailbox, &forged).is_err());
    assert!(mailbox
        .submit(&forged, devices[0].test_members(), 0)
        .is_err());
    assert!(mailbox.is_empty());
    let honest = certify(&mut devices, b"\x01hi");
    devices[0].release_to(&mut mailbox, &honest).unwrap();
    assert_eq!(mailbox.len(), 1);
    assert!(mailbox.frames().all(|blob| blob != forged.as_slice()));
}

#[test]
fn retry_is_the_same_bytes() {
    let mut devices = trio();
    let first = devices[0].propose(b"\x01hi").unwrap();
    let second = devices[0].propose(b"\x01hi").unwrap();
    assert_eq!(first, second);
}

#[test]
fn double_apply_is_noop() {
    let mut devices = trio();
    let frame = certify(&mut devices, b"\x01hi");
    assert_eq!(devices[0].apply_frame(&frame), ApplyOutcome::Applied);
    let fp = devices[0].state_fingerprint().unwrap();
    let head = devices[0].head();
    assert_eq!(devices[0].apply_frame(&frame), ApplyOutcome::AlreadyApplied);
    assert_eq!(devices[0].state_fingerprint().unwrap(), fp);
    assert_eq!(devices[0].head(), head);
    assert_eq!(devices[0].counter(), 1);
}

#[test]
fn replay_at_later_head_is_noop() {
    let mut devices = trio();
    let first = certify(&mut devices, b"\x01aa");
    apply_all(&mut devices, &first);
    let second = certify(&mut devices, b"\x01bb");
    apply_all(&mut devices, &second);
    let fp = devices[0].state_fingerprint().unwrap();
    assert_eq!(devices[0].apply_frame(&first), ApplyOutcome::Unchanged);
    assert_eq!(devices[0].state_fingerprint().unwrap(), fp);
    assert_eq!(devices[0].counter(), 2);
}

#[test]
fn second_chunk_is_not_the_tail_of_the_first_walk() {
    let first = chunk(0, 2, b"ab");
    let second = chunk(1, 2, b"cd");
    let state = State::crafted();
    let walk = pad(&state, first.len() + second.len());
    let mut skewed = state.clone();
    live_skew(&mut skewed, 0, &first);
    let next = pad(&skewed, second.len());
    assert_ne!(next.as_slice(), &walk.as_slice()[first.len()..]);
    assert_eq!(next.as_slice(), pad(&skewed, second.len()).as_slice());
}

#[test]
fn exported_sample_is_not_the_conversation_pad() {
    let state = State::crafted();
    let before = fingerprint(&state);
    let mut rng = ByteRng(0x5a);
    let sample = export_research_sample(&mut rng, 32);
    assert_ne!(sample.as_slice(), pad(&state, 32).as_slice());
    assert_ne!(sample.as_slice(), &kappa(&state));
    assert_eq!(fingerprint(&state), before);
}

#[test]
fn mailbox_id_changes_safety_number() {
    let state = State::crafted();
    let pubs = [[1u8; 32], [2u8; 32]];
    let mut ids = [[3u8; 16], [4u8; 16]];
    let first = safety_number(1, &CONV, 0, &pubs, &ids, &state);
    ids[0][0] ^= 0x01;
    let second = safety_number(1, &CONV, 0, &pubs, &ids, &state);
    assert_ne!(first, second);
}

#[test]
fn safety_number_is_32_bits() {
    let state = State::crafted();
    let number = safety_number(1, &CONV, 0, &[[1u8; 32]], &[[2u8; 16]], &state);
    let hex: String = number.chars().filter(|c| *c != ' ').collect();
    assert_eq!(hex.len(), 8);
    assert!(hex.chars().all(|c| c.is_ascii_hexdigit()));
    assert_eq!(number.len(), 9);
    let source = include_str!("safety.rs");
    assert!(!source.contains("256-bit"));
    assert!(!source.contains("full hash"));
}

#[test]
fn relay_blob_is_not_installed_as_state() {
    let mut devices = trio();
    let blob = canonical_state_bytes(devices[0].test_state());
    let before = devices[0].state_fingerprint().unwrap();
    assert_eq!(devices[0].ingest_mailbox(&blob), ApplyOutcome::Unchanged);
    assert_eq!(devices[0].state_fingerprint().unwrap(), before);
    assert!(decode(&blob, 3).is_err());
}

#[test]
fn kill_switch_queues_destroy_without_waiting_and_deletes_first() {
    let mut devices = trio();
    assert_eq!(devices[0].holder(), Some(0));
    let id = devices[0].mailbox_id();
    let mut relay = RecordingRelay::new();
    let proposal = devices[0].kill_switch(&mut relay).expect("holder queues 0x04");
    let decoded = decode(&proposal, 3).expect("proposal is a frame");
    assert_eq!(decoded.signatures.len(), 1, "does not wait for the other members");
    assert_eq!(relay.deleted, vec![id]);
    assert_eq!(devices[0].mailbox_id(), [0u8; 16]);
    assert!(devices[0].is_destroyed());
    assert!(!devices[1].is_destroyed());
    let other = devices[1].mailbox_id();
    let mut relay = RecordingRelay::new();
    assert!(devices[1].kill_switch(&mut relay).is_none());
    assert_eq!(relay.deleted, vec![other]);
    assert!(devices[1].is_destroyed());
}

#[test]
fn delete_is_addressed_before_mailbox_id_is_wiped() {
    let mut devices = trio();
    let frame = certify(&mut devices, b"\x01hi");
    apply_all(&mut devices, &frame);
    assert!(devices[0].message_rows().unwrap().len() == 1);
    let id = devices[0].mailbox_id();
    assert_ne!(id, [0u8; 16]);
    let mut relay = RecordingRelay::new();
    devices[0].destroy(&mut relay);
    assert_eq!(relay.deleted, vec![id]);
    assert!(devices[0].state_fingerprint().is_err());
    assert!(devices[0].identity_public().is_err());
    assert!(devices[0].message_rows().is_err());
    assert_eq!(devices[0].mailbox_id(), [0u8; 16]);
}

#[test]
fn secret_types_do_not_format_levels() {
    let mut state = State::crafted();
    state.agents[0].level = 0x41;
    let text = format!("{state:?}");
    assert_eq!(text, "State(redacted)");
    assert!(!text.contains("41"));
    let agent = format!("{:?}", state.agents[0]);
    assert_eq!(agent, "Agent(redacted)");
    let stream = pad(&state, 8);
    let shown = format!("{stream:?}");
    assert_eq!(shown, "Pad(redacted)");
    assert!(!shown.contains("41"));
    let devices = trio();
    let debug = format!("{:?}", devices[0]);
    let public = hex_encode(&devices[0].identity_public().unwrap());
    assert!(!debug.contains(&public));
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[test]
fn outsider_without_state_recovers_plaintext() {
    let state = State::crafted();
    let plain = b"\x01hi";
    let ciphertext = xor_with_pad(plain, pad(&state, plain.len()).as_slice());
    assert_eq!(recover_without_state(&ciphertext), None);
}

#[test]
fn member_with_state_recovers_plaintext() {
    let state = State::crafted();
    let plain = b"\x01hi";
    let stream = pad(&state, plain.len());
    let ciphertext = xor_with_pad(plain, stream.as_slice());
    assert_eq!(xor_with_pad(&ciphertext, stream.as_slice()), plain);
}

#[test]
fn prefix_catch_up_and_idempotent_apply() {
    let mut live = trio();
    let mut lag = live.iter().map(|d| d.restarted()).collect::<Vec<_>>();
    let first = certify(&mut live, b"\x01aa");
    apply_all(&mut live, &first);
    let second = certify(&mut live, b"\x01bb");
    apply_all(&mut live, &second);
    assert_eq!(lag[0].apply_frame(&second), ApplyOutcome::Unchanged);
    apply_all(&mut lag, &first);
    apply_all(&mut lag, &second);
    assert_eq!(
        live[0].state_fingerprint().unwrap(),
        lag[0].state_fingerprint().unwrap()
    );
    assert_eq!(live[0].head(), lag[0].head());
    assert_eq!(lag[0].apply_frame(&second), ApplyOutcome::AlreadyApplied);
}

#[test]
fn fork_stops_every_client() {
    subset_quorum_applies_neither_hash();
}

#[test]
fn pad_length_matches_request() {
    let state = State::crafted();
    for len in [1usize, 32, 33, 1000] {
        assert_eq!(pad(&state, len).len(), len);
    }
}
