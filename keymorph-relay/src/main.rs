//! TLS mailbox process. Member public keys are read from the stored frame.
//! The process does not recover a plaintext.

use std::net::TcpListener;
use std::sync::{Arc, Mutex};

use keymorph_relay::{dev_identity, listen, Directory};

fn main() {
    let bind = std::env::var("KEYMORPH_RELAY_BIND").unwrap_or_else(|_| "127.0.0.1:9443".to_string());
    let identity = dev_identity();
    eprintln!("pin {}", hex(&identity.pin));
    let listener = TcpListener::bind(&bind).expect("bind");
    listen(listener, &identity, Arc::new(Mutex::new(Directory::default())));
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
