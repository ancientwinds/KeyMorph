//! TLS mailbox. A slot stores a body only when the declared hash is the
//! SHA-256 of those bytes. One member set has one ciphertext, shared by every
//! mailbox of that set, including the other member's. A lied parent, a raw
//! body, and the other mailbox stay inside that set. A different member set
//! does not occupy it. The member public keys are the trailer on the frame.
//! The mailbox id is derived from those keys, so a fresh key cannot establish
//! the member set by writing first. The one frame that may follow a stored
//! certificate has that certificate's child hash as its parent, a counter one
//! greater, and a signature from every member. The same ciphertext bytes may
//! be stored again. The relay does not recover a plaintext. Delete is
//! addressed by mailbox id.

mod endpoint;

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

pub use endpoint::{
    exchange_saved, load_local_pin, load_mailbox_url, parse_mailbox_url, roundtrip_url,
    save_local_pin, save_mailbox_url, server_name, MailboxTarget,
};

use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, ServerConfig, ServerConnection, StreamOwned};
use sha2::{Digest, Sha256};

const MAX_BODY: usize = 1 << 20;

#[derive(Clone, Debug, PartialEq, Eq)]
struct Slot {
    cipher_hash: [u8; 32],
    body: Vec<u8>,
}

#[derive(Default)]
pub struct Directory {
    slots: BTreeMap<([u8; 16], [u8; 32]), Slot>,
    members: Vec<[u8; 32]>,
    /// Member indices that have presented their existing signature for a frame.
    /// This is not chain state and it does not contain a plaintext or a pad.
    receipts: BTreeMap<([u8; 16], [u8; 32]), BTreeSet<u16>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelayError {
    Conflict,
    Missing,
    TooLarge,
    Bad,
}

impl Directory {
    pub fn put(
        &mut self,
        mailbox: [u8; 16],
        slot: [u8; 32],
        cipher_hash: [u8; 32],
        body: Vec<u8>,
    ) -> Result<(), RelayError> {
        if body.is_empty() || body.len() > MAX_BODY {
            return Err(RelayError::TooLarge);
        }
        let actual = sha256(&body);
        if cipher_hash != actual {
            return Err(RelayError::Conflict);
        }
        let key = (mailbox, slot);
        if let Some(existing) = self.slots.get(&key) {
            if existing.body != body {
                return Err(RelayError::Conflict);
            }
            return Ok(());
        }
        let incoming = ciphertext_bytes(&body);
        let incoming_pubs = keymorph_core::frame::member_pubs_in(&body);
        if !incoming_pubs.is_empty() && !mailbox_matches(mailbox, &incoming_pubs) {
            return Err(RelayError::Conflict);
        }
        // One key is not an in-person member set. Writing it first, even to
        // the mailbox that key derives, must not open a later ciphertext.
        if incoming_pubs.len() == 1 {
            return Err(RelayError::Conflict);
        }
        let scope = self.member_scope(mailbox, &incoming_pubs);
        if self.signer_set_changes(mailbox, &incoming, &incoming_pubs) {
            return Err(RelayError::Conflict);
        }
        let seen = self.slots.iter().any(|((stored_mailbox, _), stored)| {
            self.in_member_scope(*stored_mailbox, &stored.body, mailbox, scope.as_deref())
                && ciphertext_bytes(&stored.body) == incoming
        });
        let scope_used = self.slots.iter().any(|((stored_mailbox, _), stored)| {
            self.in_member_scope(*stored_mailbox, &stored.body, mailbox, scope.as_deref())
        });
        let admits = if !scope_used || seen {
            self.complete_certificate_for_mailbox(mailbox, &body)
        } else {
            self.successor_of_complete_certificate(mailbox, &body)
        };
        if !admits {
            return Err(RelayError::Conflict);
        }
        self.slots.insert(
            key,
            Slot {
                cipher_hash: actual,
                body,
            },
        );
        Ok(())
    }

    pub fn get(&self, mailbox: [u8; 16], slot: [u8; 32]) -> Result<&[u8], RelayError> {
        self.slots
            .get(&(mailbox, slot))
            .map(|slot| slot.body.as_slice())
            .ok_or(RelayError::Missing)
    }

    /// Fallback public keys for a stored frame that carries none.
    /// The running process does not call this. It reads the trailer.
    pub fn set_members(&mut self, member_pubs: &[[u8; 32]]) {
        self.members = member_pubs.to_vec();
    }

    pub fn delete_mailbox(&mut self, mailbox: [u8; 16]) -> usize {
        let before = self.slots.len();
        self.slots.retain(|(id, _), _| *id != mailbox);
        self.receipts.retain(|(id, _), _| *id != mailbox);
        before - self.slots.len()
    }

    /// Record one member's existing signature on this frame's child hash.
    /// The signature is the one already on the stored certificate. Plaintext,
    /// the pad, and a hash of either are not accepted. The frame is removed
    /// only after every current member has a receipt. A duplicate does not
    /// delete it. This does not advance a chain.
    pub fn receipt(
        &mut self,
        mailbox: [u8; 16],
        slot: [u8; 32],
        member: u16,
        signature: [u8; 64],
    ) -> Result<(), RelayError> {
        let Some(stored) = self.slots.get(&(mailbox, slot)) else {
            return Err(RelayError::Missing);
        };
        let body = stored.body.clone();
        let pubs = keymorph_core::frame::member_pubs_in(&body);
        if pubs.len() < 2 || !mailbox_matches(mailbox, &pubs) {
            return Err(RelayError::Conflict);
        }
        let Ok(frame) = keymorph_core::frame::decode(&body, pubs.len()) else {
            return Err(RelayError::Conflict);
        };
        if !keymorph_core::frame::certificate_complete_pubs(&frame, &pubs) {
            return Err(RelayError::Conflict);
        }
        let Some(on_frame) = frame.signatures.iter().find(|sig| sig.index == member) else {
            return Err(RelayError::Conflict);
        };
        if usize::from(member) >= pubs.len() || on_frame.signature != signature {
            return Err(RelayError::Conflict);
        }
        let complete = {
            let recorded = self.receipts.entry((mailbox, slot)).or_default();
            if !recorded.insert(member) {
                return Ok(());
            }
            recorded.len() == pubs.len()
        };
        if complete {
            self.drop_frame(&body, &pubs);
        }
        Ok(())
    }

    fn drop_frame(&mut self, body: &[u8], pubs: &[[u8; 32]]) {
        let keys: Vec<_> = self
            .slots
            .iter()
            .filter(|((stored_mailbox, _), stored)| {
                stored.body.as_slice() == body && mailbox_matches(*stored_mailbox, pubs)
            })
            .map(|(key, _)| *key)
            .collect();
        for key in keys {
            self.slots.remove(&key);
            self.receipts.remove(&key);
        }
    }
}

pub struct Identity {
    pub cert_der: Vec<u8>,
    pub pin: [u8; 32],
    server: Arc<ServerConfig>,
}

pub fn dev_identity() -> Identity {
    let _ = rustls::crypto::ring::default_provider().install_default();
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("keymorph-relay-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp dir");
    let key_path = dir.join("key.pem");
    let cert_path = dir.join("cert.pem");
    let pkcs8_path = dir.join("key.pk8.pem");
    let cert_status = std::process::Command::new("openssl")
        .args(["req", "-x509", "-newkey", "rsa:2048", "-keyout"])
        .arg(&key_path)
        .arg("-out")
        .arg(&cert_path)
        .args(["-days", "1", "-nodes", "-subj", "/CN=localhost"])
        .status()
        .expect("openssl");
    assert!(cert_status.success(), "openssl req");
    let key_status = std::process::Command::new("openssl")
        .args(["pkcs8", "-topk8", "-nocrypt", "-in"])
        .arg(&key_path)
        .arg("-out")
        .arg(&pkcs8_path)
        .status()
        .expect("openssl pkcs8");
    assert!(key_status.success(), "openssl pkcs8");
    let cert_pem = std::fs::read(&cert_path).expect("cert");
    let key_pem = std::fs::read(&pkcs8_path).expect("key");
    let _ = std::fs::remove_dir_all(&dir);
    let mut cert_reader = std::io::Cursor::new(&cert_pem);
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<Result<Vec<_>, _>>()
        .expect("cert pem")
        .into_iter()
        .map(CertificateDer::from)
        .collect();
    let mut key_reader = std::io::Cursor::new(&key_pem);
    let key = rustls_pemfile::private_key(&mut key_reader)
        .expect("key pem")
        .expect("key present");
    let cert_der = certs[0].as_ref().to_vec();
    let pin = sha256(&cert_der);
    let server = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .expect("server config");
    Identity {
        cert_der,
        pin,
        server: Arc::new(server),
    }
}

impl Directory {
    /// An unused scope takes a body only when it is a complete certificate
    /// for the member set that derives the mailbox. A repeated ciphertext
    /// has to pass that same check, so a partial frame is not kept.
    fn complete_certificate_for_mailbox(&self, mailbox: [u8; 16], body: &[u8]) -> bool {
        use keymorph_core::frame::{
            certificate_complete_pubs, decode, MAX_MEMBERS, VERSION,
        };
        let Ok(frame) = decode(body, MAX_MEMBERS) else {
            return false;
        };
        if frame.version != VERSION {
            return false;
        }
        let pubs = keymorph_core::frame::member_pubs_in(body);
        pubs.len() >= 2
            && mailbox_matches(mailbox, &pubs)
            && certificate_complete_pubs(&frame, &pubs)
    }

    /// A new ciphertext is the next frame only when a stored frame of this
    /// member set verifies as a complete certificate and the new body is a
    /// complete certificate under that same set, its parent is that child
    /// hash, and its counter is one greater. One signature is not enough. A
    /// raw body, a lied parent, and a second frame at that same counter are
    /// not. Another member set is not this set.
    fn successor_of_complete_certificate(&self, mailbox: [u8; 16], body: &[u8]) -> bool {
        use keymorph_core::frame::{
            certificate_complete_pubs, decode, MAX_MEMBERS, VERSION,
        };
        let Ok(incoming) = decode(body, MAX_MEMBERS) else {
            return false;
        };
        if incoming.version != VERSION {
            return false;
        }
        let incoming_pubs = keymorph_core::frame::member_pubs_in(body);
        let scope = self.member_scope(mailbox, &incoming_pubs);
        let linked = self.slots.iter().any(|((stored_mailbox, _), stored)| {
            if !self.in_member_scope(*stored_mailbox, &stored.body, mailbox, scope.as_deref()) {
                return false;
            }
            let Ok(frame) = decode(&stored.body, MAX_MEMBERS) else {
                return false;
            };
            let pubs = self.pubs_for(&stored.body);
            if pubs.is_empty()
                || !certificate_complete_pubs(&frame, &pubs)
                || frame.conv != incoming.conv
            {
                return false;
            }
            let Some(next) = frame.counter.checked_add(1) else {
                return false;
            };
            let carried = keymorph_core::frame::member_pubs_in(body);
            incoming.counter == next
                && incoming.parent == frame.child_hash(&pubs)
                && (carried.is_empty() || carried == pubs)
                && certificate_complete_pubs(&incoming, &pubs)
        });
        if !linked {
            return false;
        }
        for ((stored_mailbox, _), stored) in &self.slots {
            if !self.in_member_scope(*stored_mailbox, &stored.body, mailbox, scope.as_deref()) {
                continue;
            }
            match decode(&stored.body, MAX_MEMBERS) {
                Ok(frame) => {
                    if same_step(&frame, &incoming) {
                        return false;
                    }
                }
                Err(_) if ciphertext_bytes(&stored.body) != incoming.ciphertext => {
                    return false;
                }
                Err(_) => {}
            }
        }
        true
    }

    /// The member set this body belongs to. A trailer names it. A raw body
    /// belongs to the set whose derived mailbox is this address. A mailbox
    /// with no set of its own is not mixed with the others.
    fn member_scope(&self, mailbox: [u8; 16], incoming_pubs: &[[u8; 32]]) -> Option<Vec<[u8; 32]>> {
        if !incoming_pubs.is_empty() {
            return Some(incoming_pubs.to_vec());
        }
        for (_, stored) in &self.slots {
            let pubs = keymorph_core::frame::member_pubs_in(&stored.body);
            if !pubs.is_empty() && mailbox_matches(mailbox, &pubs) {
                return Some(pubs);
            }
        }
        if !self.members.is_empty() && mailbox_matches(mailbox, &self.members) {
            return Some(self.members.clone());
        }
        None
    }

    /// Same member set, including every mailbox derived from those keys and a
    /// raw body written to one of them. An unbound mailbox stands alone.
    fn in_member_scope(
        &self,
        stored_mailbox: [u8; 16],
        stored_body: &[u8],
        mailbox: [u8; 16],
        scope: Option<&[[u8; 32]]>,
    ) -> bool {
        match scope {
            Some(pubs) => {
                let stored_pubs = keymorph_core::frame::member_pubs_in(stored_body);
                if !stored_pubs.is_empty() {
                    stored_pubs.as_slice() == pubs
                } else {
                    mailbox_matches(stored_mailbox, pubs)
                }
            }
            None => stored_mailbox == mailbox,
        }
    }

    /// Public keys carried on the stored frame. `set_members` is only the
    /// fallback for a frame that has no trailer.
    /// A later copy of a ciphertext may not present a different member set
    /// inside this set. Another set's copy is that set's own ciphertext.
    fn signer_set_changes(
        &self,
        mailbox: [u8; 16],
        ciphertext: &[u8],
        incoming_pubs: &[[u8; 32]],
    ) -> bool {
        let scope = self.member_scope(mailbox, incoming_pubs);
        self.slots.iter().any(|((stored_mailbox, _), stored)| {
            if !self.in_member_scope(*stored_mailbox, &stored.body, mailbox, scope.as_deref()) {
                return false;
            }
            if ciphertext_bytes(&stored.body) != ciphertext {
                return false;
            }
            let established = keymorph_core::frame::member_pubs_in(&stored.body);
            !established.is_empty() && established != incoming_pubs
        })
    }

    fn pubs_for(&self, body: &[u8]) -> Vec<[u8; 32]> {
        let carried = keymorph_core::frame::member_pubs_in(body);
        if carried.is_empty() {
            self.members.clone()
        } else {
            carried
        }
    }
}

/// The mailbox was fixed when the public keys were exchanged. A trailer
/// establishes that set only when the address is the id those keys derive.
fn mailbox_matches(mailbox: [u8; 16], pubs: &[[u8; 32]]) -> bool {
    (0..pubs.len() as u16).any(|index| keymorph_core::frame::mailbox_for(pubs, index) == mailbox)
}

fn same_step(stored: &keymorph_core::frame::Frame, incoming: &keymorph_core::frame::Frame) -> bool {
    stored.ciphertext != incoming.ciphertext
        && stored.parent == incoming.parent
        && stored.counter == incoming.counter
}

/// Ciphertext bytes this body would retain. A decodable frame contributes
/// its ciphertext field, so a flipped parent is still the same pad use. Any
/// other body is taken whole, so a raw ciphertext is not invisible. The
/// plaintext is not recovered.
fn ciphertext_bytes(body: &[u8]) -> Vec<u8> {
    match keymorph_core::frame::decode(body, keymorph_core::frame::MAX_MEMBERS) {
        Ok(frame) => frame.ciphertext,
        Err(_) => body.to_vec(),
    }
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    let dig = Sha256::digest(bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(&dig);
    out
}

/// Bind address for the development mailbox. A `--bind` argument wins, then
/// the environment value, then the local default. This is the listener, not
/// a client fallback.
pub fn bind_address_from(args: &[String], env_value: Option<&str>) -> String {
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        if arg == "--bind" {
            if let Some(value) = args.next() {
                return value.clone();
            }
        } else if let Some(value) = arg.strip_prefix("--bind=") {
            return value.to_string();
        } else if !arg.starts_with('-') {
            return arg.clone();
        }
    }
    env_value.unwrap_or("127.0.0.1:9443").to_string()
}

pub fn open_listener(bind: &str) -> Result<TcpListener, RelayError> {
    TcpListener::bind(bind).map_err(|_| RelayError::Bad)
}

/// Development mailbox process. The pin is printed for the operator to carry.
/// No secret file is written.
pub fn run_dev_mailbox() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let env_bind = std::env::var("KEYMORPH_RELAY_BIND").ok();
    let bind = bind_address_from(&args, env_bind.as_deref());
    let identity = dev_identity();
    eprintln!("pin {}", hex_pin(&identity.pin));
    eprintln!("mailbox {bind}");
    let listener = open_listener(&bind).expect("bind");
    listen(listener, &identity, Arc::new(Mutex::new(Directory::default())));
}

fn hex_pin(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub fn listen(listener: TcpListener, identity: &Identity, directory: Arc<Mutex<Directory>>) {
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        let _ = handle(stream, &identity.server, &directory);
    }
}

fn handle(stream: TcpStream, config: &Arc<ServerConfig>, directory: &Arc<Mutex<Directory>>) -> Result<(), RelayError> {
    let conn = ServerConnection::new(Arc::clone(config)).map_err(|_| RelayError::Bad)?;
    let mut tls = StreamOwned::new(conn, stream);
    let response = match read_request(&mut tls) {
        Ok(request) => dispatch(directory, request),
        Err(err) => Response { status: status_byte(err), body: Vec::new() },
    };
    write_response(&mut tls, &response).map_err(|_| RelayError::Bad)
}

struct Request {
    op: u8,
    mailbox: [u8; 16],
    slot: [u8; 32],
    cipher_hash: [u8; 32],
    body: Vec<u8>,
}

struct Response {
    status: u8,
    body: Vec<u8>,
}

fn dispatch(directory: &Arc<Mutex<Directory>>, request: Request) -> Response {
    let mut dir = directory.lock().unwrap_or_else(|poison| poison.into_inner());
    match request.op {
        1 => match dir.put(request.mailbox, request.slot, request.cipher_hash, request.body) {
            Ok(()) => Response { status: 0, body: Vec::new() },
            Err(err) => Response { status: status_byte(err), body: Vec::new() },
        },
        2 => match dir.get(request.mailbox, request.slot) {
            Ok(body) => Response { status: 0, body: body.to_vec() },
            Err(err) => Response { status: status_byte(err), body: Vec::new() },
        },
        3 => {
            dir.delete_mailbox(request.mailbox);
            Response { status: 0, body: Vec::new() }
        }
        4 => match take_receipt(&mut dir, &request) {
            Ok(()) => Response { status: 0, body: Vec::new() },
            Err(err) => Response { status: status_byte(err), body: Vec::new() },
        },
        _ => Response { status: status_byte(RelayError::Bad), body: Vec::new() },
    }
}

fn take_receipt(dir: &mut Directory, request: &Request) -> Result<(), RelayError> {
    if request.cipher_hash != [0u8; 32] || request.body.len() != 66 {
        return Err(RelayError::Bad);
    }
    let member = u16::from_be_bytes([request.body[0], request.body[1]]);
    let mut signature = [0u8; 64];
    signature.copy_from_slice(&request.body[2..]);
    dir.receipt(request.mailbox, request.slot, member, signature)
}

fn status_byte(err: RelayError) -> u8 {
    match err {
        RelayError::Conflict => 2,
        RelayError::Missing => 1,
        RelayError::TooLarge | RelayError::Bad => 3,
    }
}

fn read_exact(stream: &mut impl Read, buf: &mut [u8]) -> Result<(), RelayError> {
    stream.read_exact(buf).map_err(|_| RelayError::Bad)
}

fn read_request(stream: &mut impl Read) -> Result<Request, RelayError> {
    let mut op = [0u8; 1];
    read_exact(stream, &mut op)?;
    let mut mailbox = [0u8; 16];
    let mut slot = [0u8; 32];
    let mut cipher_hash = [0u8; 32];
    let mut len_buf = [0u8; 4];
    read_exact(stream, &mut mailbox)?;
    read_exact(stream, &mut slot)?;
    read_exact(stream, &mut cipher_hash)?;
    read_exact(stream, &mut len_buf)?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_BODY {
        return Err(RelayError::TooLarge);
    }
    let mut body = vec![0u8; len];
    if len > 0 {
        read_exact(stream, &mut body)?;
    }
    Ok(Request {
        op: op[0],
        mailbox,
        slot,
        cipher_hash,
        body,
    })
}

fn write_response(stream: &mut impl Write, response: &Response) -> Result<(), RelayError> {
    stream.write_all(&[response.status]).map_err(|_| RelayError::Bad)?;
    let len = u32::try_from(response.body.len()).map_err(|_| RelayError::TooLarge)?;
    stream.write_all(&len.to_be_bytes()).map_err(|_| RelayError::Bad)?;
    stream.write_all(&response.body).map_err(|_| RelayError::Bad)?;
    stream.flush().map_err(|_| RelayError::Bad)
}

#[derive(Debug)]
struct Pin([u8; 32]);

impl rustls::client::danger::ServerCertVerifier for Pin {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        if sha256(end_entity.as_ref()) == self.0 {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General("pin mismatch".into()))
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn client_config(pin: [u8; 32]) -> ClientConfig {
    let mut config = ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Pin(pin)))
        .with_no_client_auth();
    config.enable_sni = false;
    config
}

pub fn roundtrip(address: &str, pin: [u8; 32], request: &[u8]) -> Result<Vec<u8>, RelayError> {
    let tcp = TcpStream::connect(address).map_err(|_| RelayError::Bad)?;
    let name = server_name(address)?;
    let conn = ClientConnection::new(Arc::new(client_config(pin)), name).map_err(|_| RelayError::Bad)?;
    let mut tls = StreamOwned::new(conn, tcp);
    tls.write_all(request).map_err(|_| RelayError::Bad)?;
    tls.flush().map_err(|_| RelayError::Bad)?;
    let mut status = [0u8; 1];
    tls.read_exact(&mut status).map_err(|_| RelayError::Bad)?;
    let mut len_buf = [0u8; 4];
    tls.read_exact(&mut len_buf).map_err(|_| RelayError::Bad)?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_BODY {
        return Err(RelayError::TooLarge);
    }
    let mut body = vec![0u8; len];
    if len > 0 {
        tls.read_exact(&mut body).map_err(|_| RelayError::Bad)?;
    }
    let mut out = Vec::with_capacity(5 + body.len());
    out.push(status[0]);
    out.extend_from_slice(&len_buf);
    out.extend(body);
    Ok(out)
}

pub fn encode_put(mailbox: [u8; 16], slot: [u8; 32], cipher_hash: [u8; 32], body: &[u8]) -> Vec<u8> {
    encode(1, mailbox, slot, cipher_hash, body)
}

pub fn encode_get(mailbox: [u8; 16], slot: [u8; 32]) -> Vec<u8> {
    encode(2, mailbox, slot, [0u8; 32], &[])
}

pub fn encode_delete(mailbox: [u8; 16]) -> Vec<u8> {
    encode(3, mailbox, [0u8; 32], [0u8; 32], &[])
}

/// Send the receipt for a frame this phone decrypted. A failed decrypt does
/// not touch the server. The request is the member's existing signature.
pub fn send_decryption_receipt(
    device: &keymorph_core::Device,
    frame: &[u8],
    address: &str,
    pin: [u8; 32],
) -> Result<bool, RelayError> {
    deliver_decryption_receipt(device, frame, |request| {
        roundtrip(address, pin, request).map(|_| ())
    })
}

pub fn deliver_decryption_receipt<F>(
    device: &keymorph_core::Device,
    frame: &[u8],
    mut send: F,
) -> Result<bool, RelayError>
where
    F: FnMut(&[u8]) -> Result<(), RelayError>,
{
    let Some(receipt) = device.receipt_after_decrypt(frame) else {
        return Ok(false);
    };
    let request = encode_receipt(receipt.mailbox, receipt.slot, receipt.member, &receipt.signature);
    send(&request)?;
    Ok(true)
}

/// A receipt is the member index and the signature already on the frame.
/// The hash field is zero. The plaintext and the pad are not in the request.
pub fn encode_receipt(mailbox: [u8; 16], slot: [u8; 32], member: u16, signature: &[u8; 64]) -> Vec<u8> {
    let mut body = Vec::with_capacity(66);
    body.extend_from_slice(&member.to_be_bytes());
    body.extend_from_slice(signature);
    encode(4, mailbox, slot, [0u8; 32], &body)
}

fn encode(op: u8, mailbox: [u8; 16], slot: [u8; 32], cipher_hash: [u8; 32], body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 16 + 32 + 32 + 4 + body.len());
    out.push(op);
    out.extend_from_slice(&mailbox);
    out.extend_from_slice(&slot);
    out.extend_from_slice(&cipher_hash);
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(body);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    fn certified_body() -> (Vec<u8>, [u8; 16]) {
        use ed25519_dalek::SigningKey;
        use keymorph_core::frame::{
            attach_member_pubs, child_hash, mailbox_for, sign_hash, Frame, MemberSig, VERSION,
        };
        let keys = [
            SigningKey::from_bytes(&[2u8; 32]),
            SigningKey::from_bytes(&[3u8; 32]),
        ];
        let pubs = [
            keys[0].verifying_key().to_bytes(),
            keys[1].verifying_key().to_bytes(),
        ];
        let ciphertext = b"cipher".to_vec();
        let parent = [7u8; 32];
        let conv = [4u8; 16];
        let hash = child_hash(VERSION, &conv, &parent, 0, &ciphertext, &pubs);
        let body = attach_member_pubs(
            Frame {
                version: VERSION,
                conv,
                parent,
                counter: 0,
                ciphertext,
                signatures: vec![
                    MemberSig {
                        index: 0,
                        signature: sign_hash(&keys[0], &hash),
                    },
                    MemberSig {
                        index: 1,
                        signature: sign_hash(&keys[1], &hash),
                    },
                ],
            }
            .encode()
            .unwrap(),
            &pubs,
        )
        .unwrap();
        (body, mailbox_for(&pubs, 0))
    }

    #[test]
    fn one_ciphertext_per_slot_and_delete_by_mailbox() {
        let mut dir = Directory::default();
        let (body, mailbox) = certified_body();
        let slot = [2u8; 32];
        let naked = b"cipher".to_vec();
        assert_eq!(
            dir.put(mailbox, slot, sha256(&naked), naked),
            Err(RelayError::Conflict)
        );
        assert!(dir.get(mailbox, slot).is_err());
        let hash = sha256(&body);
        dir.put(mailbox, slot, hash, body.clone()).unwrap();
        assert_eq!(
            dir.put(mailbox, slot, [4u8; 32], b"other".to_vec()),
            Err(RelayError::Conflict)
        );
        let longer = b"cipher-plus-sig".to_vec();
        assert_eq!(dir.put(mailbox, slot, hash, longer.clone()), Err(RelayError::Conflict));
        assert_eq!(
            dir.put(mailbox, slot, sha256(&longer), longer),
            Err(RelayError::Conflict)
        );
        assert_eq!(dir.get(mailbox, slot).unwrap(), body.as_slice());
        assert_eq!(dir.delete_mailbox(mailbox), 1);
        assert_eq!(dir.get(mailbox, slot), Err(RelayError::Missing));
    }

    #[test]
    fn tls_put_get_and_a_wrong_pin_fails() {
        let identity = dev_identity();
        let directory = Arc::new(Mutex::new(Directory::default()));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let config = Arc::clone(&identity.server);
        let dir = Arc::clone(&directory);
        thread::spawn(move || {
            for _ in 0..3 {
                if let Ok((stream, _)) = listener.accept() {
                    handle(stream, &config, &dir).ok();
                }
            }
        });
        let (body, mailbox) = certified_body();
        let slot = [8u8; 32];
        let hash = sha256(&body);
        let response = roundtrip(&address, identity.pin, &encode_put(mailbox, slot, hash, &body)).unwrap();
        assert_eq!(response[0], 0);
        let response = roundtrip(&address, identity.pin, &encode_get(mailbox, slot)).unwrap();
        assert_eq!(response[0], 0);
        assert!(response.ends_with(&body));
        assert!(roundtrip(&address, [0u8; 32], &encode_get(mailbox, slot)).is_err());
    }

    #[test]
    fn listener_accepts_a_configured_bind_address() {
        assert_eq!(
            bind_address_from(&["--bind".into(), "127.0.0.1:0".into()], Some("10.0.0.1:1")),
            "127.0.0.1:0"
        );
        assert_eq!(bind_address_from(&[], Some("192.0.2.10:9443")), "192.0.2.10:9443");
        assert_eq!(bind_address_from(&[], None), "127.0.0.1:9443");
        let configured = bind_address_from(&["127.0.0.1:0".into()], None);
        let listener = open_listener(&configured).unwrap();
        let bound = listener.local_addr().unwrap();
        assert_eq!(bound.ip().to_string(), "127.0.0.1");
        assert_ne!(bound.port(), 0);
        drop(listener);
        assert!(open_listener("").is_err());
        assert!(open_listener("not-an-address").is_err());
    }

    fn stored_room() -> (keymorph_core::Device, keymorph_core::Device, Vec<u8>, [u8; 16], [u8; 32]) {
        let mut devices = keymorph_core::chain::room(2, keymorph_core::State::crafted(), [4u8; 16]).unwrap();
        let mut frame = devices[0].propose(b"\x01hello").unwrap();
        frame = devices[1].co_sign(&frame).unwrap();
        let decoded = keymorph_core::frame::decode(&frame, 2).unwrap();
        let mailbox = devices[0].mailbox_id();
        let slot = decoded.parent;
        let peer = devices.pop().unwrap();
        let holder = devices.pop().unwrap();
        (holder, peer, frame, mailbox, slot)
    }

    fn signatures_of(frame: &[u8]) -> ([u8; 64], [u8; 64]) {
        let decoded = keymorph_core::frame::decode(frame, 2).unwrap();
        let sig = |index: u16| {
            decoded
                .signatures
                .iter()
                .find(|item| item.index == index)
                .unwrap()
                .signature
        };
        (sig(0), sig(1))
    }

    fn put_frame(dir: &mut Directory, mailbox: [u8; 16], slot: [u8; 32], frame: &[u8]) {
        dir.put(mailbox, slot, sha256(frame), frame.to_vec()).unwrap();
    }

    #[test]
    fn all_members_receipts_delete_the_frame() {
        let (mut holder, peer, frame, mailbox, slot) = stored_room();
        let head = holder.head();
        let counter = holder.counter();
        let peer_head = peer.head();
        let peer_counter = peer.counter();
        let (sig0, sig1) = signatures_of(&frame);
        let plain = b"\x01hello";
        let mut dir = Directory::default();
        put_frame(&mut dir, mailbox, slot, &frame);
        let other = peer.mailbox_id();
        put_frame(&mut dir, other, slot, &frame);
        let encoded = encode_receipt(mailbox, slot, 0, &sig0);
        assert!(!encoded.windows(plain.len()).any(|window| window == plain));
        assert_eq!(&encoded[49..81], &[0u8; 32]);
        dir.receipt(mailbox, slot, 0, sig0).unwrap();
        assert_eq!(dir.get(mailbox, slot).unwrap(), frame.as_slice());
        dir.receipt(mailbox, slot, 0, sig0).unwrap();
        assert_eq!(dir.get(mailbox, slot).unwrap(), frame.as_slice());
        dir.receipt(mailbox, slot, 1, sig1).unwrap();
        assert_eq!(dir.get(mailbox, slot), Err(RelayError::Missing));
        assert_eq!(dir.get(other, slot), Err(RelayError::Missing));
        assert_eq!(holder.head(), head);
        assert_eq!(holder.counter(), counter);
        assert_eq!(peer.head(), peer_head);
        assert_eq!(peer.counter(), peer_counter);
        assert_eq!(holder.apply_frame(&frame), keymorph_core::ApplyOutcome::Applied);
        assert_eq!(holder.counter(), counter + 1);
    }

    #[test]
    fn a_missing_member_does_not_delete_the_frame() {
        let (_holder, _peer, frame, mailbox, slot) = stored_room();
        let (sig0, _) = signatures_of(&frame);
        let mut dir = Directory::default();
        put_frame(&mut dir, mailbox, slot, &frame);
        dir.receipt(mailbox, slot, 0, sig0).unwrap();
        assert_eq!(dir.get(mailbox, slot).unwrap(), frame.as_slice());
    }

    #[test]
    fn a_bad_receipt_does_not_delete_the_frame() {
        let (_holder, _peer, frame, mailbox, slot) = stored_room();
        let (sig0, _) = signatures_of(&frame);
        let mut dir = Directory::default();
        put_frame(&mut dir, mailbox, slot, &frame);
        let mut flipped = sig0;
        flipped[0] ^= 0xff;
        assert_eq!(dir.receipt(mailbox, slot, 0, flipped), Err(RelayError::Conflict));
        assert_eq!(dir.receipt(mailbox, slot, 9, sig0), Err(RelayError::Conflict));
        assert_eq!(dir.receipt(mailbox, slot, 1, sig0), Err(RelayError::Conflict));
        assert_eq!(dir.receipt(mailbox, [0x11; 32], 0, sig0), Err(RelayError::Missing));
        let mut request = Request {
            op: 4,
            mailbox,
            slot,
            cipher_hash: sha256(b"\x01hello"),
            body: encode_receipt(mailbox, slot, 0, &sig0).split_off(1 + 16 + 32 + 32 + 4),
        };
        assert_eq!(take_receipt(&mut dir, &request), Err(RelayError::Bad));
        request.cipher_hash = [0u8; 32];
        request.body = b"\x01hello".to_vec();
        assert_eq!(take_receipt(&mut dir, &request), Err(RelayError::Bad));
        dir.receipt(mailbox, slot, 0, sig0).unwrap();
        assert_eq!(dir.get(mailbox, slot).unwrap(), frame.as_slice());
    }

    #[test]
    fn a_successful_decrypt_sends_the_receipt_and_a_failed_decrypt_does_not() {
        let (holder, peer, frame, _mailbox, slot) = stored_room();
        let plain = b"\x01hello";
        let (_, sig1) = signatures_of(&frame);
        let head = peer.head();
        let counter = peer.counter();
        let holder_head = holder.head();
        let holder_counter = holder.counter();
        let mut sent = Vec::new();
        assert!(deliver_decryption_receipt(&peer, &frame, |request| {
            sent.push(request.to_vec());
            Ok(())
        })
        .unwrap());
        let expected = encode_receipt(peer.mailbox_id(), slot, peer.index(), &sig1);
        assert_eq!(sent, vec![expected]);
        assert!(!sent[0].windows(plain.len()).any(|window| window == plain));
        assert_eq!(&sent[0][49..81], &[0u8; 32]);
        assert_eq!(peer.head(), head);
        assert_eq!(peer.counter(), counter);
        let mut bad = frame.clone();
        bad[61] ^= 0xff;
        let mut failed_sent = false;
        assert!(!deliver_decryption_receipt(&peer, &bad, |_| {
            failed_sent = true;
            Ok(())
        })
        .unwrap());
        assert!(!failed_sent);
        assert_eq!(holder.head(), holder_head);
        assert_eq!(holder.counter(), holder_counter);

        let identity = dev_identity();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let config = Arc::clone(&identity.server);
        let directory = Arc::new(Mutex::new(Directory::default()));
        let dir = Arc::clone(&directory);
        thread::spawn(move || {
            for _ in 0..2 {
                if let Ok((stream, _)) = listener.accept() {
                    handle(stream, &config, &dir).ok();
                }
            }
        });
        let put = roundtrip(
            &address,
            identity.pin,
            &encode_put(peer.mailbox_id(), slot, sha256(&frame), &frame),
        )
        .unwrap();
        assert_eq!(put[0], 0);
        let mut response = Vec::new();
        assert!(deliver_decryption_receipt(&peer, &frame, |request| {
            response = roundtrip(&address, identity.pin, request)?;
            Ok(())
        })
        .unwrap());
        assert_eq!(response.first().copied(), Some(0));
        assert!(!send_decryption_receipt(&peer, &bad, &address, identity.pin).unwrap());
    }
}
