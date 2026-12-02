//! The mailbox address is a URL the operator types. An empty or invalid
//! URL is refused. The TLS pin is a separate file the operator carries in
//! person. This module does not read a pin from a mailbox response.

use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;

use rustls::pki_types::ServerName;

use crate::{roundtrip, RelayError};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MailboxTarget {
    pub host: String,
    pub port: u16,
}

impl MailboxTarget {
    pub fn socket_address(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    pub fn canonical(&self) -> String {
        format!("tls://{}", self.socket_address())
    }
}

pub fn parse_mailbox_url(raw: &str) -> Result<MailboxTarget, RelayError> {
    if raw.is_empty() || raw.chars().any(char::is_whitespace) {
        return Err(RelayError::Bad);
    }
    let Some(rest) = raw.strip_prefix("tls://") else {
        return Err(RelayError::Bad);
    };
    if rest.contains(['/', '?', '#', '@', '\\']) {
        return Err(RelayError::Bad);
    }
    let (host_raw, port_raw) = split_host_port(rest)?;
    if port_raw.starts_with('+') || !port_raw.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(RelayError::Bad);
    }
    let port = port_raw.parse::<u16>().map_err(|_| RelayError::Bad)?;
    if port == 0 || port_raw != port.to_string() {
        return Err(RelayError::Bad);
    }
    Ok(MailboxTarget {
        host: normalize_host(&host_raw)?,
        port,
    })
}

pub fn save_mailbox_url(path: &Path, raw: &str) -> Result<MailboxTarget, RelayError> {
    let target = parse_mailbox_url(raw)?;
    write_private(path, &format!("{}\n", target.canonical()))?;
    Ok(target)
}

pub fn load_mailbox_url(path: &Path) -> Result<MailboxTarget, RelayError> {
    let text = fs::read_to_string(path).map_err(|_| RelayError::Bad)?;
    let Some(line) = text.strip_suffix('\n') else {
        return Err(RelayError::Bad);
    };
    if line.is_empty() || line.contains('\n') {
        return Err(RelayError::Bad);
    }
    parse_mailbox_url(line)
}

pub fn save_local_pin(path: &Path, pin: [u8; 32]) -> Result<(), RelayError> {
    write_private(path, &format!("{}\n", hex(&pin)))
}

pub fn load_local_pin(path: &Path) -> Result<[u8; 32], RelayError> {
    let text = fs::read_to_string(path).map_err(|_| RelayError::Bad)?;
    let Some(line) = text.strip_suffix('\n') else {
        return Err(RelayError::Bad);
    };
    if line.contains('\n') {
        return Err(RelayError::Bad);
    }
    parse_pin(line)
}

/// Dial the URL stored on this device. The pin is the local file, not a
/// value read from the mailbox.
pub fn exchange_saved(
    url_path: &Path,
    pin_path: &Path,
    request: &[u8],
) -> Result<Vec<u8>, RelayError> {
    let target = load_mailbox_url(url_path)?;
    let pin = load_local_pin(pin_path)?;
    roundtrip(&target.socket_address(), pin, request)
}

pub fn roundtrip_url(url: &str, pin: [u8; 32], request: &[u8]) -> Result<Vec<u8>, RelayError> {
    let target = parse_mailbox_url(url)?;
    roundtrip(&target.socket_address(), pin, request)
}

pub fn server_name(address: &str) -> Result<ServerName<'static>, RelayError> {
    if let Ok(socket) = address.parse::<SocketAddr>() {
        return Ok(ServerName::from(socket.ip()));
    }
    let host = address
        .rsplit_once(':')
        .map(|(host, _)| host)
        .unwrap_or(address);
    let host = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);
    ServerName::try_from(host.to_string()).map_err(|_| RelayError::Bad)
}

fn split_host_port(rest: &str) -> Result<(String, &str), RelayError> {
    if let Some(host) = rest.strip_prefix('[') {
        let (host, port) = host.split_once("]:").ok_or(RelayError::Bad)?;
        if host.is_empty() || port.is_empty() {
            return Err(RelayError::Bad);
        }
        return Ok((host.to_string(), port));
    }
    let (host, port) = rest.rsplit_once(':').ok_or(RelayError::Bad)?;
    if host.is_empty() || host.contains(':') || port.is_empty() {
        return Err(RelayError::Bad);
    }
    Ok((host.to_string(), port))
}

fn normalize_host(host: &str) -> Result<String, RelayError> {
    if host.is_empty() {
        return Err(RelayError::Bad);
    }
    if host.contains('.')
        && host
            .split('.')
            .all(|label| !label.is_empty() && label.bytes().all(|byte| byte.is_ascii_digit()))
    {
        let ip: Ipv4Addr = host.parse().map_err(|_| RelayError::Bad)?;
        if host != ip.to_string() {
            return Err(RelayError::Bad);
        }
        return Ok(ip.to_string());
    }
    if host.contains(':') {
        let ip: Ipv6Addr = host.parse().map_err(|_| RelayError::Bad)?;
        return Ok(ip.to_string());
    }
    let lower = host.to_ascii_lowercase();
    if !valid_dns(&lower) {
        return Err(RelayError::Bad);
    }
    Ok(lower)
}

fn valid_dns(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    host.split('.').all(|label| {
        let bytes = label.as_bytes();
        !bytes.is_empty()
            && bytes.len() <= 63
            && bytes.first().is_some_and(|c| c.is_ascii_alphanumeric())
            && bytes.last().is_some_and(|c| c.is_ascii_alphanumeric())
            && bytes
                .iter()
                .all(|c| c.is_ascii_alphanumeric() || *c == b'-')
    })
}

fn parse_pin(hex_str: &str) -> Result<[u8; 32], RelayError> {
    if hex_str.len() != 64 || !hex_str.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(RelayError::Bad);
    }
    let mut out = [0u8; 32];
    for index in 0..32 {
        out[index] = u8::from_str_radix(&hex_str[index * 2..index * 2 + 2], 16)
            .map_err(|_| RelayError::Bad)?;
    }
    Ok(out)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn write_private(path: &Path, text: &str) -> Result<(), RelayError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|_| RelayError::Bad)?;
        }
    }
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, text).map_err(|_| RelayError::Bad)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))
            .map_err(|_| RelayError::Bad)?;
    }
    fs::rename(&tmp, path).map_err(|_| RelayError::Bad)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use std::thread;

    #[test]
    fn empty_and_invalid_urls_are_refused() {
        for raw in [
            "",
            " ",
            "tls://127.0.0.1:9443 ",
            "TLS://127.0.0.1:9443",
            "https://127.0.0.1:9443",
            "127.0.0.1:9443",
            "tls://127.0.0.1",
            "tls://127.0.0.1:",
            "tls://127.0.0.1:0",
            "tls://127.0.0.1:65536",
            "tls://127.0.0.1:09443",
            "tls://127.0.0.1:9443/",
            "tls://127.0.0.1:9443?pin=ab",
            "tls://user@127.0.0.1:9443",
            "tls://127.0.0.1:9443#pin",
            "tls://999.0.0.1:9443",
            "tls://[::1]",
            "tls://",
        ] {
            assert!(parse_mailbox_url(raw).is_err(), "{raw}");
        }
    }

    #[test]
    fn a_tls_url_is_the_dial_address() {
        let target = parse_mailbox_url("tls://Mailbox.Example:9443").unwrap();
        assert_eq!(target.canonical(), "tls://mailbox.example:9443");
        assert_eq!(target.socket_address(), "mailbox.example:9443");
        let v6 = parse_mailbox_url("tls://[::1]:9443").unwrap();
        assert_eq!(v6.socket_address(), "[::1]:9443");
        assert!(matches!(
            server_name("127.0.0.1:9443").unwrap(),
            ServerName::IpAddress(_)
        ));
        assert!(matches!(
            server_name("mailbox.example:9443").unwrap(),
            ServerName::DnsName(_)
        ));
    }

    #[test]
    fn a_refused_url_does_not_replace_the_saved_one() {
        let dir = std::env::temp_dir().join(format!("km-url-keep-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let url_path = dir.join("mailbox-url");
        save_mailbox_url(&url_path, "tls://mailbox.example:9443").unwrap();
        let before = fs::read(&url_path).unwrap();
        assert!(save_mailbox_url(&url_path, "").is_err());
        assert!(save_mailbox_url(&url_path, "tls://127.0.0.1:9443?pin=abcd").is_err());
        assert_eq!(fs::read(&url_path).unwrap(), before);
        assert!(!String::from_utf8(before).unwrap().contains("pin"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_client_dials_the_saved_url_and_a_local_pin() {
        let identity = crate::dev_identity();
        let listener = crate::open_listener("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let config = Arc::clone(&identity.server);
        let directory = Arc::new(Mutex::new(crate::Directory::default()));
        let dir_handle = Arc::clone(&directory);
        thread::spawn(move || {
            for _ in 0..2 {
                if let Ok((stream, _)) = listener.accept() {
                    crate::handle(stream, &config, &dir_handle).ok();
                }
            }
        });
        let dir = std::env::temp_dir().join(format!(
            "km-url-dial-{}-{}",
            std::process::id(),
            address.replace(':', "-")
        ));
        let _ = fs::remove_dir_all(&dir);
        let url_path = dir.join("mailbox-url");
        let pin_path = dir.join("mailbox-pin");
        save_mailbox_url(&url_path, &format!("tls://{address}")).unwrap();
        save_local_pin(&pin_path, identity.pin).unwrap();
        let stored = fs::read_to_string(&url_path).unwrap();
        assert_eq!(stored, format!("tls://{address}\n"));
        assert!(!stored.contains(&hex(&identity.pin)));
        let response = exchange_saved(
            &url_path,
            &pin_path,
            &crate::encode_get([1u8; 16], [2u8; 32]),
        )
        .unwrap();
        assert_eq!(response[0], 1);
        let mut wrong = identity.pin;
        wrong[0] ^= 0xff;
        assert!(roundtrip_url(
            &format!("tls://{address}"),
            wrong,
            &crate::encode_get([1u8; 16], [2u8; 32])
        )
        .is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}
