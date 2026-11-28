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
    let first = certify(&mut devices, first_plain);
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
    let first = certify(&mut devices, first_plain);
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
    let first = certify(&mut devices, first_plain);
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

#[test]
fn complete_certificate_can_be_followed_by_the_next_counter() {
    let mut devices = room();
    let plain = b"\x01hello";
    let certified = certify(&mut devices, plain);
    let evil_plain = b"\x01evil!";
    let evil = devices[0].malicious_ciphertext(evil_plain).unwrap();
    let pubs = devices[0].member_pubs();
    let cert = keymorph_core::frame::decode(&certified, 2).unwrap();
    assert!(keymorph_core::frame::certificate_complete_pubs(&cert, &pubs));
    let evil_ct = keymorph_core::frame::decode(&evil, 2).unwrap().ciphertext;
    let xor_c: Vec<u8> = cert.ciphertext.iter().zip(&evil_ct).map(|(a, b)| a ^ b).collect();
    let xor_p: Vec<u8> = plain.iter().zip(evil_plain).map(|(a, b)| a ^ b).collect();
    assert_eq!(xor_c, xor_p);

    assert_eq!(devices[0].apply_frame(&certified), ApplyOutcome::Applied);
    assert_eq!(devices[1].apply_frame(&certified), ApplyOutcome::Applied);
    let proposed = devices[0].propose(b"\x01next").unwrap();
    let next = devices[1].co_sign(&proposed).unwrap();
    let next_frame = keymorph_core::frame::decode(&next, 2).unwrap();
    assert!(keymorph_core::frame::certificate_complete_pubs(&next_frame, &pubs));
    assert_eq!(next_frame.counter, cert.counter + 1);
    assert_eq!(next_frame.parent, cert.child_hash(&pubs));

    let mut dir = Directory::default();
    dir.set_members(&pubs);
    let mailbox = devices[0].mailbox_id();
    let other = devices[1].mailbox_id();
    dir.put(mailbox, cert.parent, sha256(&certified), certified.clone()).unwrap();
    assert_eq!(
        dir.put(other, cert.parent, sha256(&evil), evil),
        Err(RelayError::Conflict)
    );
    let raw = next_frame.ciphertext.clone();
    let raw_slot = other_slot(next_frame.parent);
    assert_eq!(
        dir.put(mailbox, raw_slot, sha256(&raw), raw),
        Err(RelayError::Conflict)
    );
    let mut lied = next.clone();
    lied[17] ^= 0xff;
    assert_ne!(
        keymorph_core::frame::decode(&lied, 2).unwrap().parent,
        cert.child_hash(&pubs)
    );
    assert_eq!(
        dir.put(other, raw_slot, sha256(&lied), lied),
        Err(RelayError::Conflict)
    );

    dir.put(other, next_frame.parent, sha256(&next), next.clone()).unwrap();
    assert_eq!(dir.get(other, next_frame.parent).unwrap(), next.as_slice());
    dir.put(mailbox, next_frame.parent, sha256(&next), next.clone()).unwrap();
    assert_eq!(dir.get(mailbox, next_frame.parent).unwrap(), next.as_slice());

    let second = keymorph_core::frame::Frame {
        ciphertext: b"other-pad-use".to_vec(),
        ..next_frame.clone()
    }
    .encode()
    .unwrap();
    let mut slot = next_frame.parent;
    slot[1] ^= 0xff;
    assert_eq!(
        dir.put(mailbox, slot, sha256(&second), second),
        Err(RelayError::Conflict)
    );
    assert!(dir.get(mailbox, slot).is_err());
    assert_eq!(dir.get(mailbox, cert.parent).unwrap(), certified.as_slice());
}

#[test]
fn incomplete_certificate_cannot_be_followed_by_the_next_counter() {
    let mut devices = room();
    let partial = devices[0].propose(b"\x01hello").unwrap();
    let pubs = devices[0].member_pubs();
    let decoded = keymorph_core::frame::decode(&partial, 2).unwrap();
    assert!(!keymorph_core::frame::certificate_complete_pubs(&decoded, &pubs));
    let parent = decoded.child_hash(&pubs);
    let counter = decoded.counter + 1;
    let crafted = keymorph_core::frame::Frame {
        parent,
        counter,
        ciphertext: b"second-use".to_vec(),
        signatures: vec![keymorph_core::frame::MemberSig {
            index: 0,
            signature: [7u8; 64],
        }],
        ..decoded.clone()
    }
    .encode()
    .unwrap();
    let crafted_frame = keymorph_core::frame::decode(&crafted, 2).unwrap();
    assert_eq!(crafted_frame.counter, decoded.counter + 1);
    assert_eq!(crafted_frame.parent, parent);

    let mut dir = Directory::default();
    dir.set_members(&pubs);
    let mailbox = devices[0].mailbox_id();
    let other = devices[1].mailbox_id();
    assert_eq!(
        dir.put(mailbox, decoded.parent, sha256(&partial), partial.clone()),
        Err(RelayError::Conflict)
    );
    assert!(dir.get(mailbox, decoded.parent).is_err());
    assert_eq!(
        dir.put(other, crafted_frame.parent, sha256(&crafted), crafted.clone()),
        Err(RelayError::Conflict)
    );
    assert_eq!(
        dir.put(mailbox, crafted_frame.parent, sha256(&crafted), crafted),
        Err(RelayError::Conflict)
    );
    assert!(dir.get(mailbox, decoded.parent).is_err());
    assert!(dir.get(other, crafted_frame.parent).is_err());
}

fn put_status(address: &str, pin: [u8; 32], mailbox: [u8; 16], slot: [u8; 32], body: &[u8]) -> u8 {
    let response = roundtrip(address, pin, &encode_put(mailbox, slot, sha256(body), body)).expect("put");
    response[0]
}

#[test]
fn running_process_reads_member_keys_from_the_stored_frame() {
    let mut devices = room();
    let plain = b"\x01hello";
    let partial = devices[0].propose(plain).unwrap();
    let pubs = keymorph_core::frame::member_pubs_in(&partial);
    assert_eq!(pubs, devices[0].member_pubs());
    let decoded = keymorph_core::frame::decode(&partial, 2).unwrap();
    assert!(!keymorph_core::frame::certificate_complete_pubs(&decoded, &pubs));
    let early = keymorph_core::frame::Frame {
        parent: decoded.child_hash(&pubs),
        counter: decoded.counter + 1,
        ciphertext: b"second-use".to_vec(),
        signatures: vec![keymorph_core::frame::MemberSig {
            index: 0,
            signature: [7u8; 64],
        }],
        ..decoded.clone()
    }
    .encode()
    .unwrap();

    let identity = dev_identity();
    let pin = identity.pin;
    let directory = Arc::new(Mutex::new(Directory::default()));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap().to_string();
    thread::spawn(move || listen(listener, &identity, directory));

    let mailbox = devices[0].mailbox_id();
    let other = devices[1].mailbox_id();
    assert_eq!(put_status(&address, pin, mailbox, decoded.parent, &partial), 2);
    let missing_partial = roundtrip(&address, pin, &encode_get(mailbox, decoded.parent)).unwrap();
    assert_eq!(missing_partial[0], 1);
    assert_eq!(
        put_status(&address, pin, other, early_parent(&early), &early),
        2,
        "an incomplete certificate does not open the next counter"
    );

    let evil_plain = b"\x01evil!";
    let evil = devices[0].malicious_ciphertext(evil_plain).unwrap();
    let evil_ct = keymorph_core::frame::decode(&evil, 2).unwrap().ciphertext;
    let xor_c: Vec<u8> = decoded.ciphertext.iter().zip(&evil_ct).map(|(a, b)| a ^ b).collect();
    let xor_p: Vec<u8> = plain.iter().zip(evil_plain).map(|(a, b)| a ^ b).collect();
    assert_eq!(xor_c, xor_p);
    let mut lied = evil.clone();
    lied[17] ^= 0xff;
    let lied_slot = other_slot(decoded.parent);
    let raw_slot = [0x11u8; 32];
    let cert_slot = [0x22u8; 32];
    assert_ne!(lied_slot, decoded.parent);
    assert_ne!(raw_slot, decoded.parent);
    assert_ne!(cert_slot, decoded.parent);
    assert_eq!(put_status(&address, pin, mailbox, lied_slot, &lied), 2);
    assert_eq!(put_status(&address, pin, mailbox, raw_slot, &evil_ct), 2);
    assert_eq!(put_status(&address, pin, other, decoded.parent, &evil), 2);

    let certified = devices[1].co_sign(&partial).unwrap();
    assert!(keymorph_core::frame::certificate_complete_pubs(
        &keymorph_core::frame::decode(&certified, 2).unwrap(),
        &keymorph_core::frame::member_pubs_in(&certified)
    ));
    assert_eq!(put_status(&address, pin, mailbox, cert_slot, &certified), 0);

    assert_eq!(devices[0].apply_frame(&certified), ApplyOutcome::Applied);
    assert_eq!(devices[1].apply_frame(&certified), ApplyOutcome::Applied);
    let proposed = devices[0].propose(b"\x01next").unwrap();
    let next = devices[1].co_sign(&proposed).unwrap();
    let next_frame = keymorph_core::frame::decode(&next, 2).unwrap();
    assert!(keymorph_core::frame::certificate_complete_pubs(&next_frame, &pubs));
    assert_ne!(next_frame.parent, decoded.parent);
    assert_ne!(next_frame.parent, cert_slot);
    assert_eq!(next_frame.parent, decoded.child_hash(&pubs));
    assert_eq!(next_frame.counter, decoded.counter + 1);
    let mut lied_next = next.clone();
    lied_next[17] ^= 0xff;
    assert_eq!(put_status(&address, pin, other, next_frame.parent, &lied_next), 2);
    assert_eq!(put_status(&address, pin, other, next_frame.parent, &next), 0);
    let got = roundtrip(&address, pin, &encode_get(other, next_frame.parent)).unwrap();
    assert_eq!(got[0], 0);
    assert_eq!(&got[5..], next.as_slice());
    assert_eq!(put_status(&address, pin, mailbox, next_frame.parent, &next), 0);

    let second = keymorph_core::frame::Frame {
        ciphertext: b"other-pad-use".to_vec(),
        ..next_frame
    }
    .encode()
    .unwrap();
    let mut extra = next_frame_slot_from(&next);
    extra[1] ^= 0xff;
    assert_eq!(put_status(&address, pin, mailbox, extra, &second), 2);
}

fn early_parent(frame: &[u8]) -> [u8; 32] {
    let decoded = keymorph_core::frame::decode(frame, 2).unwrap();
    decoded.parent
}

fn next_frame_slot_from(frame: &[u8]) -> [u8; 32] {
    let decoded = keymorph_core::frame::decode(frame, 2).unwrap();
    decoded.parent
}

fn listen_on() -> (String, [u8; 32]) {
    let identity = dev_identity();
    let pin = identity.pin;
    let directory = Arc::new(Mutex::new(Directory::default()));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap().to_string();
    thread::spawn(move || listen(listener, &identity, directory));
    (address, pin)
}

#[test]
fn running_process_rejects_an_unsigned_successor() {
    let mut devices = room();
    let plain = b"\x01hello";
    let evil_plain = b"\x01evil!";
    let certified = certify(&mut devices, plain);
    let evil = devices[0].malicious_ciphertext(evil_plain).unwrap();
    let pubs = keymorph_core::frame::member_pubs_in(&certified);
    let cert = keymorph_core::frame::decode(&certified, 2).unwrap();
    let evil_ct = keymorph_core::frame::decode(&evil, 2).unwrap().ciphertext;
    let xor_c: Vec<u8> = cert.ciphertext.iter().zip(&evil_ct).map(|(a, b)| a ^ b).collect();
    let xor_p: Vec<u8> = plain.iter().zip(evil_plain).map(|(a, b)| a ^ b).collect();
    assert_eq!(xor_c, xor_p);
    let parent = cert.child_hash(&pubs);
    let mut rewritten = evil;
    rewritten[17..49].copy_from_slice(&parent);
    rewritten[49..57].copy_from_slice(&1u64.to_be_bytes());
    let unsigned = keymorph_core::frame::attach_member_pubs(
        keymorph_core::frame::Frame {
            version: cert.version,
            conv: cert.conv,
            parent,
            counter: 1,
            ciphertext: evil_ct,
            signatures: vec![keymorph_core::frame::MemberSig {
                index: 0,
                signature: [7u8; 64],
            }],
        }
        .encode()
        .unwrap(),
        &pubs,
    )
    .unwrap();
    assert!(!keymorph_core::frame::signatures_match_pubs(
        &keymorph_core::frame::decode(&rewritten, 2).unwrap(),
        &pubs
    ));
    assert!(!keymorph_core::frame::signatures_match_pubs(
        &keymorph_core::frame::decode(&unsigned, 2).unwrap(),
        &pubs
    ));

    let (address, pin) = listen_on();
    let mailbox = devices[0].mailbox_id();
    assert_eq!(put_status(&address, pin, mailbox, cert.parent, &certified), 0);
    assert_eq!(put_status(&address, pin, mailbox, parent, &rewritten), 2);
    assert_eq!(put_status(&address, pin, mailbox, [0x44; 32], &unsigned), 2);

    assert_eq!(devices[0].apply_frame(&certified), ApplyOutcome::Applied);
    assert_eq!(devices[1].apply_frame(&certified), ApplyOutcome::Applied);
    let proposed = devices[0].propose(b"\x01next").unwrap();
    let next = devices[1].co_sign(&proposed).unwrap();
    let next_frame = keymorph_core::frame::decode(&next, 2).unwrap();
    assert_eq!(next_frame.parent, parent);
    assert_eq!(next_frame.counter, 1);
    assert!(keymorph_core::frame::certificate_complete_pubs(&next_frame, &pubs));
    assert_eq!(put_status(&address, pin, mailbox, next_frame.parent, &next), 0);
    let got = roundtrip(&address, pin, &encode_get(mailbox, next_frame.parent)).unwrap();
    assert_eq!(&got[5..], next.as_slice());
}

#[test]
fn running_process_rejects_a_one_member_successor() {
    let mut devices = room();
    let certified = certify(&mut devices, b"\x01hello");
    let pubs = keymorph_core::frame::member_pubs_in(&certified);
    let cert = keymorph_core::frame::decode(&certified, 2).unwrap();
    let (address, pin) = listen_on();
    let mailbox = devices[0].mailbox_id();
    assert_eq!(put_status(&address, pin, mailbox, cert.parent, &certified), 0);
    assert_eq!(devices[0].apply_frame(&certified), ApplyOutcome::Applied);
    assert_eq!(devices[1].apply_frame(&certified), ApplyOutcome::Applied);

    let partial = devices[0].propose(b"\x01other").unwrap();
    let decoded = keymorph_core::frame::decode(&partial, 2).unwrap();
    assert_eq!(decoded.parent, cert.child_hash(&pubs));
    assert_eq!(decoded.counter, cert.counter + 1);
    assert_eq!(keymorph_core::frame::member_pubs_in(&partial), pubs);
    assert!(keymorph_core::frame::signatures_match_pubs(&decoded, &pubs));
    assert!(!keymorph_core::frame::certificate_complete_pubs(&decoded, &pubs));
    assert_eq!(put_status(&address, pin, mailbox, decoded.parent, &partial), 2);
    let missing = roundtrip(&address, pin, &encode_get(mailbox, decoded.parent)).unwrap();
    assert_eq!(missing[0], 1);

    let full = devices[1].co_sign(&partial).unwrap();
    assert!(keymorph_core::frame::certificate_complete_pubs(
        &keymorph_core::frame::decode(&full, 2).unwrap(),
        &pubs
    ));
    assert_eq!(put_status(&address, pin, mailbox, decoded.parent, &full), 0);
    let got = roundtrip(&address, pin, &encode_get(mailbox, decoded.parent)).unwrap();
    assert_eq!(&got[5..], full.as_slice());
}

fn one_key_certificate(
    fresh: &ed25519_dalek::SigningKey,
    conv: [u8; 16],
    parent: [u8; 32],
    counter: u64,
    ciphertext: &[u8],
) -> Vec<u8> {
    let pubs = [fresh.verifying_key().to_bytes()];
    let hash = keymorph_core::frame::child_hash(
        keymorph_core::frame::VERSION,
        &conv,
        &parent,
        counter,
        ciphertext,
        &pubs,
    );
    keymorph_core::frame::attach_member_pubs(
        keymorph_core::frame::Frame {
            version: keymorph_core::frame::VERSION,
            conv,
            parent,
            counter,
            ciphertext: ciphertext.to_vec(),
            signatures: vec![keymorph_core::frame::MemberSig {
                index: 0,
                signature: keymorph_core::frame::sign_hash(fresh, &hash),
            }],
        }
        .encode()
        .unwrap(),
        &pubs,
    )
    .unwrap()
}

fn two_key_certificate(
    keys: &[ed25519_dalek::SigningKey; 2],
    conv: [u8; 16],
    parent: [u8; 32],
    counter: u64,
    ciphertext: &[u8],
) -> Vec<u8> {
    let pubs = [
        keys[0].verifying_key().to_bytes(),
        keys[1].verifying_key().to_bytes(),
    ];
    let hash = keymorph_core::frame::child_hash(
        keymorph_core::frame::VERSION,
        &conv,
        &parent,
        counter,
        ciphertext,
        &pubs,
    );
    keymorph_core::frame::attach_member_pubs(
        keymorph_core::frame::Frame {
            version: keymorph_core::frame::VERSION,
            conv,
            parent,
            counter,
            ciphertext: ciphertext.to_vec(),
            signatures: vec![
                keymorph_core::frame::MemberSig {
                    index: 0,
                    signature: keymorph_core::frame::sign_hash(&keys[0], &hash),
                },
                keymorph_core::frame::MemberSig {
                    index: 1,
                    signature: keymorph_core::frame::sign_hash(&keys[1], &hash),
                },
            ],
        }
        .encode()
        .unwrap(),
        &pubs,
    )
    .unwrap()
}

#[test]
fn running_process_rejects_a_trailer_less_first_body() {
    let mut devices = room();
    let certified = certify(&mut devices, b"\x01hello");
    let frame = keymorph_core::frame::decode(&certified, 2).unwrap();
    let naked = frame.encode().unwrap();
    assert!(keymorph_core::frame::member_pubs_in(&naked).is_empty());
    let mailbox = devices[0].mailbox_id();
    assert_eq!(mailbox, keymorph_core::frame::mailbox_for(&devices[0].member_pubs(), 0));

    let (address, pin) = listen_on();
    assert_eq!(put_status(&address, pin, mailbox, frame.parent, &naked), 2);
    let missing = roundtrip(&address, pin, &encode_get(mailbox, frame.parent)).unwrap();
    assert_eq!(missing[0], 1);
    assert_eq!(put_status(&address, pin, mailbox, frame.parent, &certified), 0);
    let got = roundtrip(&address, pin, &encode_get(mailbox, frame.parent)).unwrap();
    assert_eq!(&got[5..], certified.as_slice());
}

#[test]
fn running_process_rejects_a_one_signature_first_body() {
    let mut devices = room();
    let partial = devices[0].propose(b"\x01hello").unwrap();
    let decoded = keymorph_core::frame::decode(&partial, 2).unwrap();
    let pubs = devices[0].member_pubs();
    assert!(!keymorph_core::frame::certificate_complete_pubs(&decoded, &pubs));
    let mailbox = devices[0].mailbox_id();

    let (address, pin) = listen_on();
    assert_eq!(put_status(&address, pin, mailbox, decoded.parent, &partial), 2);
    let missing = roundtrip(&address, pin, &encode_get(mailbox, decoded.parent)).unwrap();
    assert_eq!(missing[0], 1);

    let certified = devices[1].co_sign(&partial).unwrap();
    assert!(keymorph_core::frame::certificate_complete_pubs(
        &keymorph_core::frame::decode(&certified, 2).unwrap(),
        &pubs
    ));
    assert_eq!(put_status(&address, pin, mailbox, decoded.parent, &certified), 0);

    let mut repeat = decoded.parent;
    repeat[0] ^= 0xff;
    assert_ne!(repeat, decoded.parent);
    assert_eq!(put_status(&address, pin, mailbox, repeat, &partial), 2);
    let missing_repeat = roundtrip(&address, pin, &encode_get(mailbox, repeat)).unwrap();
    assert_eq!(missing_repeat[0], 1);
    let got = roundtrip(&address, pin, &encode_get(mailbox, decoded.parent)).unwrap();
    assert_eq!(&got[5..], certified.as_slice());
}

#[test]
fn running_process_rejects_a_fresh_key_on_an_empty_mailbox() {
    let mut devices = room();
    let plain = b"\x01hello";
    let evil_plain = b"\x01evil!";
    let other_plain = b"\x01other";
    let partial = devices[0].propose(plain).unwrap();
    let evil = devices[0].malicious_ciphertext(evil_plain).unwrap();
    let other = devices[0].malicious_ciphertext(other_plain).unwrap();
    let decoded = keymorph_core::frame::decode(&partial, 2).unwrap();
    let evil_ct = keymorph_core::frame::decode(&evil, 2).unwrap().ciphertext;
    let other_ct = keymorph_core::frame::decode(&other, 2).unwrap().ciphertext;
    let xor_c: Vec<u8> = decoded.ciphertext.iter().zip(&evil_ct).map(|(a, b)| a ^ b).collect();
    let xor_p: Vec<u8> = plain.iter().zip(evil_plain).map(|(a, b)| a ^ b).collect();
    assert_eq!(xor_c, xor_p);

    let fresh = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
    let fresh_pubs = [fresh.verifying_key().to_bytes()];
    let honest_pubs = devices[0].member_pubs();
    let mailbox = devices[0].mailbox_id();
    assert_eq!(mailbox, keymorph_core::frame::mailbox_for(&honest_pubs, 0));
    assert_ne!(mailbox, keymorph_core::frame::mailbox_for(&fresh_pubs, 0));

    let first = one_key_certificate(&fresh, decoded.conv, decoded.parent, 0, &decoded.ciphertext);
    let first_frame = keymorph_core::frame::decode(&first, 1).unwrap();
    assert!(keymorph_core::frame::certificate_complete_pubs(&first_frame, &fresh_pubs));
    let second_parent = first_frame.child_hash(&fresh_pubs);
    let second = one_key_certificate(&fresh, decoded.conv, second_parent, 1, &evil_ct);
    let second_frame = keymorph_core::frame::decode(&second, 1).unwrap();
    let third_parent = second_frame.child_hash(&fresh_pubs);
    let third = one_key_certificate(&fresh, decoded.conv, third_parent, 2, &other_ct);

    let (address, pin) = listen_on();
    let fresh_mailbox = keymorph_core::frame::mailbox_for(&fresh_pubs, 0);
    assert_eq!(put_status(&address, pin, mailbox, decoded.parent, &first), 2);
    assert_eq!(put_status(&address, pin, fresh_mailbox, decoded.parent, &first), 2);
    assert_eq!(put_status(&address, pin, mailbox, second_parent, &second), 2);
    assert_eq!(put_status(&address, pin, fresh_mailbox, second_parent, &second), 2);
    assert_eq!(put_status(&address, pin, mailbox, third_parent, &third), 2);
    assert_eq!(put_status(&address, pin, fresh_mailbox, third_parent, &third), 2);
    let missing_pad = roundtrip(&address, pin, &encode_get(mailbox, second_parent)).unwrap();
    assert_eq!(missing_pad[0], 1);
    let missing_fresh = roundtrip(&address, pin, &encode_get(fresh_mailbox, second_parent)).unwrap();
    assert_eq!(missing_fresh[0], 1);
    let missing_third = roundtrip(&address, pin, &encode_get(mailbox, third_parent)).unwrap();
    assert_eq!(missing_third[0], 1);

    let certified = devices[1].co_sign(&partial).unwrap();
    assert!(keymorph_core::frame::certificate_complete_pubs(
        &keymorph_core::frame::decode(&certified, 2).unwrap(),
        &honest_pubs
    ));
    assert_eq!(put_status(&address, pin, mailbox, decoded.parent, &certified), 0);
    let got = roundtrip(&address, pin, &encode_get(mailbox, decoded.parent)).unwrap();
    assert_eq!(&got[5..], certified.as_slice());

    assert_eq!(devices[0].apply_frame(&certified), ApplyOutcome::Applied);
    assert_eq!(devices[1].apply_frame(&certified), ApplyOutcome::Applied);
    let proposed = devices[0].propose(b"\x01next").unwrap();
    let next = devices[1].co_sign(&proposed).unwrap();
    let next_frame = keymorph_core::frame::decode(&next, 2).unwrap();
    assert!(keymorph_core::frame::certificate_complete_pubs(&next_frame, &honest_pubs));
    assert_eq!(put_status(&address, pin, mailbox, next_frame.parent, &next), 0);
    let got_next = roundtrip(&address, pin, &encode_get(mailbox, next_frame.parent)).unwrap();
    assert_eq!(&got_next[5..], next.as_slice());
}

#[test]
fn running_process_scopes_ciphertext_to_the_member_set() {
    let mut devices = room();
    let plain = b"\x01hello";
    let evil_plain = b"\x01evil!";
    let partial = devices[0].propose(plain).unwrap();
    let evil = devices[0].malicious_ciphertext(evil_plain).unwrap();
    let decoded = keymorph_core::frame::decode(&partial, 2).unwrap();
    let evil_ct = keymorph_core::frame::decode(&evil, 2).unwrap().ciphertext;
    let xor_c: Vec<u8> = decoded.ciphertext.iter().zip(&evil_ct).map(|(a, b)| a ^ b).collect();
    let xor_p: Vec<u8> = plain.iter().zip(evil_plain).map(|(a, b)| a ^ b).collect();
    assert_eq!(xor_c, xor_p);

    let keys = [
        ed25519_dalek::SigningKey::from_bytes(&[4u8; 32]),
        ed25519_dalek::SigningKey::from_bytes(&[6u8; 32]),
    ];
    let fresh_pubs = [
        keys[0].verifying_key().to_bytes(),
        keys[1].verifying_key().to_bytes(),
    ];
    let honest_pubs = devices[0].member_pubs();
    assert_ne!(fresh_pubs.as_slice(), honest_pubs.as_slice());
    let fresh_mailbox = keymorph_core::frame::mailbox_for(&fresh_pubs, 0);
    let mailbox = devices[0].mailbox_id();
    let other = devices[1].mailbox_id();
    assert_ne!(fresh_mailbox, mailbox);
    assert_ne!(fresh_mailbox, other);
    assert_eq!(other, keymorph_core::frame::mailbox_for(&honest_pubs, 1));

    let fresh_cert = two_key_certificate(&keys, decoded.conv, decoded.parent, 0, &decoded.ciphertext);
    let fresh_frame = keymorph_core::frame::decode(&fresh_cert, 2).unwrap();
    assert!(keymorph_core::frame::certificate_complete_pubs(&fresh_frame, &fresh_pubs));
    let follow_parent = fresh_frame.child_hash(&fresh_pubs);
    let fresh_follow = two_key_certificate(&keys, decoded.conv, follow_parent, 1, &evil_ct);
    assert!(keymorph_core::frame::certificate_complete_pubs(
        &keymorph_core::frame::decode(&fresh_follow, 2).unwrap(),
        &fresh_pubs
    ));

    let (address, pin) = listen_on();
    assert_eq!(put_status(&address, pin, fresh_mailbox, decoded.parent, &fresh_cert), 0);
    assert_eq!(put_status(&address, pin, fresh_mailbox, follow_parent, &fresh_follow), 0);
    let stored_follow = roundtrip(&address, pin, &encode_get(fresh_mailbox, follow_parent)).unwrap();
    assert_eq!(&stored_follow[5..], fresh_follow.as_slice());

    let certified = devices[1].co_sign(&partial).unwrap();
    assert!(keymorph_core::frame::certificate_complete_pubs(
        &keymorph_core::frame::decode(&certified, 2).unwrap(),
        &honest_pubs
    ));
    assert_eq!(put_status(&address, pin, mailbox, decoded.parent, &certified), 0);
    let got = roundtrip(&address, pin, &encode_get(mailbox, decoded.parent)).unwrap();
    assert_eq!(&got[5..], certified.as_slice());

    let evil_parent = keymorph_core::frame::decode(&evil, 2).unwrap().parent;
    assert_eq!(put_status(&address, pin, other, evil_parent, &evil), 2);
    let missing = roundtrip(&address, pin, &encode_get(other, evil_parent)).unwrap();
    assert_eq!(missing[0], 1);
    assert_eq!(
        roundtrip(&address, pin, &encode_get(mailbox, decoded.parent)).unwrap()[5..],
        certified
    );
}

#[test]
fn running_process_rejects_a_fresh_key_on_the_same_ciphertext() {
    let mut devices = room();
    let plain = b"\x01hello";
    let evil_plain = b"\x01evil!";
    let partial = devices[0].propose(plain).unwrap();
    let evil = devices[0].malicious_ciphertext(evil_plain).unwrap();
    let decoded = keymorph_core::frame::decode(&partial, 2).unwrap();
    let evil_ct = keymorph_core::frame::decode(&evil, 2).unwrap().ciphertext;
    let xor_c: Vec<u8> = decoded.ciphertext.iter().zip(&evil_ct).map(|(a, b)| a ^ b).collect();
    let xor_p: Vec<u8> = plain.iter().zip(evil_plain).map(|(a, b)| a ^ b).collect();
    assert_eq!(xor_c, xor_p);

    let fresh = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
    let fresh_pubs = [fresh.verifying_key().to_bytes()];
    let forged_hash = keymorph_core::frame::child_hash(
        keymorph_core::frame::VERSION,
        &decoded.conv,
        &decoded.parent,
        decoded.counter,
        &decoded.ciphertext,
        &fresh_pubs,
    );
    let forged = keymorph_core::frame::attach_member_pubs(
        keymorph_core::frame::Frame {
            signatures: vec![keymorph_core::frame::MemberSig {
                index: 0,
                signature: keymorph_core::frame::sign_hash(&fresh, &forged_hash),
            }],
            ..decoded.clone()
        }
        .encode()
        .unwrap(),
        &fresh_pubs,
    )
    .unwrap();
    let forged_frame = keymorph_core::frame::decode(&forged, 2).unwrap();
    assert!(keymorph_core::frame::certificate_complete_pubs(
        &forged_frame,
        &fresh_pubs
    ));
    let follow_parent = forged_frame.child_hash(&fresh_pubs);
    let follow_hash = keymorph_core::frame::child_hash(
        keymorph_core::frame::VERSION,
        &decoded.conv,
        &follow_parent,
        1,
        &evil_ct,
        &fresh_pubs,
    );
    let follow = keymorph_core::frame::attach_member_pubs(
        keymorph_core::frame::Frame {
            version: keymorph_core::frame::VERSION,
            conv: decoded.conv,
            parent: follow_parent,
            counter: 1,
            ciphertext: evil_ct,
            signatures: vec![keymorph_core::frame::MemberSig {
                index: 0,
                signature: keymorph_core::frame::sign_hash(&fresh, &follow_hash),
            }],
        }
        .encode()
        .unwrap(),
        &fresh_pubs,
    )
    .unwrap();

    let certified = devices[1].co_sign(&partial).unwrap();
    let (address, pin) = listen_on();
    let mailbox = devices[0].mailbox_id();
    assert_eq!(put_status(&address, pin, mailbox, decoded.parent, &certified), 0);
    assert_eq!(put_status(&address, pin, mailbox, [0x55; 32], &forged), 2);
    assert_eq!(put_status(&address, pin, mailbox, follow_parent, &follow), 2);
    let got = roundtrip(&address, pin, &encode_get(mailbox, decoded.parent)).unwrap();
    assert_eq!(&got[5..], certified.as_slice());
    let missing = roundtrip(&address, pin, &encode_get(mailbox, follow_parent)).unwrap();
    assert_eq!(missing[0], 1);
}
