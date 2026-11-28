//! Mailbox plus core, then two in-process clients and one relay.
//!
//! No phone is involved. The second client does not apply until it reads the
//! blob back from the relay.

use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::thread;

use keymorph_core::map::State;
use keymorph_core::{ApplyOutcome, Device, Mailbox};
use keymorph_relay::{dev_identity, encode_get, encode_put, listen, roundtrip, Directory, RelayError};
use sha2::{Digest, Sha256};

fn sha256(bytes: &[u8]) -> [u8; 32] {
    let dig = Sha256::digest(bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(&dig);
    out
}

fn room() -> Vec<Device> {
    keymorph_core::chain::room(2, State::crafted(), [7u8; 16]).expect("room")
}

fn certify(devices: &mut [Device], plain: &[u8]) -> Vec<u8> {
    let proposed = devices[0].propose(plain).expect("holder proposes");
    assert_eq!(
        devices[1].apply_frame(&proposed),
        ApplyOutcome::Unchanged,
        "a proposer-only frame is not a certificate"
    );
    assert_eq!(devices[1].counter(), 0);
    devices[1].co_sign(&proposed).expect("peer signs")
}

#[test]
fn mailbox_certifies_then_the_offline_peer_catches_up() {
    let mut devices = room();
    let plain = b"\x01hello";
    let certified = certify(&mut devices, plain);
    let mut mailbox = Mailbox::new();
    devices[0].release_to(&mut mailbox, &certified).expect("release");
    assert_eq!(devices[0].apply_frame(&certified), ApplyOutcome::Applied);
    assert_eq!(devices[1].counter(), 0, "the peer has not applied yet");
    let stored: Vec<Vec<u8>> = mailbox.frames().map(|frame| frame.to_vec()).collect();
    assert_eq!(stored.len(), 1);
    assert_eq!(devices[1].ingest_mailbox(&stored[0]), ApplyOutcome::Applied);
    assert_eq!(devices[0].head(), devices[1].head());
    assert_eq!(devices[0].counter(), devices[1].counter());
    assert_eq!(devices[1].message_rows().unwrap(), vec![plain.to_vec()]);
}

#[test]
fn two_clients_one_relay_one_message_and_an_offline_catch_up() {
    let mut devices = room();
    let plain = b"\x01hello";
    let certified = certify(&mut devices, plain);
    let identity = dev_identity();
    let pin = identity.pin;
    let directory = Arc::new(Mutex::new(Directory::default()));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap().to_string();
    thread::spawn(move || listen(listener, &identity, directory));

    let parent = devices[0].head();
    let digest = Sha256::digest(&certified);
    let mut cipher_hash = [0u8; 32];
    cipher_hash.copy_from_slice(&digest);
    let mailbox = devices[0].mailbox_id();
    let put = roundtrip(&address, pin, &encode_put(mailbox, parent, cipher_hash, &certified)).expect("put");
    assert_eq!(put[0], 0);

    assert_eq!(devices[0].apply_frame(&certified), ApplyOutcome::Applied);
    assert_eq!(devices[1].counter(), 0);
    assert_ne!(certified, plain.as_slice());

    let got = roundtrip(&address, pin, &encode_get(mailbox, parent)).expect("get");
    assert_eq!(got[0], 0);
    let fetched = &got[5..];
    assert_eq!(fetched, certified.as_slice());
    assert_eq!(devices[1].apply_frame(fetched), ApplyOutcome::Applied);
    assert_eq!(devices[0].head(), devices[1].head());
    assert_eq!(devices[1].message_rows().unwrap(), vec![plain.to_vec()]);
    assert_eq!(devices[0].message_rows().unwrap(), devices[1].message_rows().unwrap());
}

#[test]
fn relay_does_not_keep_two_uses_of_one_pad() {
    let mut devices = room();
    let first_plain = b"\x01one";
    let second_plain = b"\x01two";
    let first = devices[0].propose(first_plain).unwrap();
    let second = devices[0].malicious_ciphertext(second_plain).unwrap();
    let c1 = keymorph_core::frame::decode(&first, 2).unwrap().ciphertext;
    let c2 = keymorph_core::frame::decode(&second, 2).unwrap().ciphertext;
    let xor_c: Vec<u8> = c1.iter().zip(c2.iter()).map(|(a, b)| a ^ b).collect();
    let xor_p: Vec<u8> = first_plain.iter().zip(second_plain.iter()).map(|(a, b)| a ^ b).collect();
    assert_eq!(xor_c, xor_p);

    let mut dir = Directory::default();
    let mailbox = devices[0].mailbox_id();
    let parent = devices[0].head();
    let mut other_slot = parent;
    other_slot[0] ^= 0xff;
    dir.put(mailbox, parent, sha256(&first), first.clone()).unwrap();
    assert_eq!(
        dir.put(mailbox, other_slot, sha256(&second), second),
        Err(RelayError::Conflict)
    );
    assert_eq!(dir.get(mailbox, parent).unwrap(), first.as_slice());
    assert!(dir.get(mailbox, other_slot).is_err());
}

fn pad_pair() -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>, [u8; 16], [u8; 32]) {
    let mut devices = room();
    let first_plain = b"\x01one";
    let second_plain = b"\x01two";
    let first = devices[0].propose(first_plain).unwrap();
    let second = devices[0].malicious_ciphertext(second_plain).unwrap();
    let c1 = keymorph_core::frame::decode(&first, 2).unwrap().ciphertext;
    let c2 = keymorph_core::frame::decode(&second, 2).unwrap().ciphertext;
    let xor_c: Vec<u8> = c1.iter().zip(&c2).map(|(a, b)| a ^ b).collect();
    let xor_p: Vec<u8> = first_plain.iter().zip(second_plain).map(|(a, b)| a ^ b).collect();
    assert_eq!(xor_c, xor_p);
    let mailbox = devices[0].mailbox_id();
    let parent = devices[0].head();
    assert_ne!(mailbox, devices[1].mailbox_id());
    (first, second, c2, xor_p, mailbox, parent)
}

fn other_slot(parent: [u8; 32]) -> [u8; 32] {
    let mut slot = parent;
    slot[0] ^= 0xff;
    slot
}

#[test]
fn relay_rejects_a_lied_parent_for_the_same_pad() {
    let (first, second, _, _, mailbox, parent) = pad_pair();
    let mut lied = second;
    lied[17] ^= 0xff;
    let honest = keymorph_core::frame::decode(&first, 2).unwrap();
    let forged = keymorph_core::frame::decode(&lied, 2).unwrap();
    assert_ne!(honest.parent, forged.parent);
    assert_ne!(honest.ciphertext, forged.ciphertext);

    let mut dir = Directory::default();
    let slot = other_slot(parent);
    dir.put(mailbox, parent, sha256(&first), first.clone()).unwrap();
    assert_eq!(
        dir.put(mailbox, slot, sha256(&lied), lied),
        Err(RelayError::Conflict)
    );
    assert_eq!(dir.get(mailbox, parent).unwrap(), first.as_slice());
    assert!(dir.get(mailbox, slot).is_err());
}

#[test]
fn relay_rejects_a_raw_second_ciphertext() {
    let (first, _, raw, _, mailbox, parent) = pad_pair();
    assert!(keymorph_core::frame::decode(&raw, 2).is_err());
    let mut dir = Directory::default();
    let slot = other_slot(parent);
    dir.put(mailbox, parent, sha256(&first), first.clone()).unwrap();
    assert_eq!(
        dir.put(mailbox, slot, sha256(&raw), raw),
        Err(RelayError::Conflict)
    );
    assert_eq!(dir.get(mailbox, parent).unwrap(), first.as_slice());
    assert!(dir.get(mailbox, slot).is_err());
}

#[test]
fn relay_rejects_the_second_ciphertext_in_another_mailbox() {
    let mut devices = room();
    let first_plain = b"\x01one";
    let second_plain = b"\x01two";
    let first = devices[0].propose(first_plain).unwrap();
    let second = devices[0].malicious_ciphertext(second_plain).unwrap();
    let c1 = keymorph_core::frame::decode(&first, 2).unwrap().ciphertext;
    let c2 = keymorph_core::frame::decode(&second, 2).unwrap().ciphertext;
    let xor_c: Vec<u8> = c1.iter().zip(&c2).map(|(a, b)| a ^ b).collect();
    let xor_p: Vec<u8> = first_plain.iter().zip(second_plain).map(|(a, b)| a ^ b).collect();
    assert_eq!(xor_c, xor_p);

    let mailbox = devices[0].mailbox_id();
    let other = devices[1].mailbox_id();
    let parent = devices[0].head();
    assert_ne!(mailbox, other);
    let mut dir = Directory::default();
    dir.put(mailbox, parent, sha256(&first), first.clone()).unwrap();
    assert_eq!(
        dir.put(other, parent, sha256(&second), second),
        Err(RelayError::Conflict)
    );
    assert_eq!(dir.get(mailbox, parent).unwrap(), first.as_slice());
    assert!(dir.get(other, parent).is_err());
    dir.put(other, parent, sha256(&first), first.clone()).unwrap();
    assert_eq!(dir.get(other, parent).unwrap(), first.as_slice());
}
