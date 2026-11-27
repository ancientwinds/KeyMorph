//! In-person transfer. A header names the room. The state travels in QR
//! payloads while the people are together. Neither frame goes to the relay.

use zeroize::Zeroize;

use keymorph_core::State;

pub const PAYLOAD: usize = 180;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemberCard {
    pub public_key: [u8; 32],
    pub mailbox_id: [u8; 16],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    pub version: u8,
    pub conv: [u8; 16],
    pub holder: u16,
    pub members: Vec<MemberCard>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TransferError {
    Truncated,
    Version,
    Gap,
    Empty,
}

impl Header {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(21 + self.members.len() * 48);
        out.push(self.version);
        out.extend_from_slice(&self.conv);
        out.extend_from_slice(&self.holder.to_be_bytes());
        out.extend_from_slice(&(self.members.len() as u16).to_be_bytes());
        for member in &self.members {
            out.extend_from_slice(&member.public_key);
            out.extend_from_slice(&member.mailbox_id);
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, TransferError> {
        if bytes.len() < 21 {
            return Err(TransferError::Truncated);
        }
        if bytes[0] != 1 {
            return Err(TransferError::Version);
        }
        let mut conv = [0u8; 16];
        conv.copy_from_slice(&bytes[1..17]);
        let holder = u16::from_be_bytes([bytes[17], bytes[18]]);
        let count = u16::from_be_bytes([bytes[19], bytes[20]]) as usize;
        let rest = &bytes[21..];
        if rest.len() != count * 48 {
            return Err(TransferError::Truncated);
        }
        let mut members = Vec::with_capacity(count);
        for card in rest.chunks(48) {
            let mut public_key = [0u8; 32];
            let mut mailbox_id = [0u8; 16];
            public_key.copy_from_slice(&card[..32]);
            mailbox_id.copy_from_slice(&card[32..]);
            members.push(MemberCard {
                public_key,
                mailbox_id,
            });
        }
        Ok(Self {
            version: 1,
            conv,
            holder,
            members,
        })
    }
}

/// One QR payload. `index` is the state chunk, not the header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StateChunk {
    pub index: u16,
    pub count: u16,
    pub payload: Vec<u8>,
}

impl Drop for StateChunk {
    fn drop(&mut self) {
        self.payload.zeroize();
    }
}

impl StateChunk {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(6 + self.payload.len());
        out.extend_from_slice(b"KMQ1");
        out.extend_from_slice(&self.index.to_be_bytes());
        out.extend_from_slice(&self.count.to_be_bytes());
        out.extend_from_slice(&(self.payload.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.payload);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, TransferError> {
        if bytes.len() < 10 || &bytes[..4] != b"KMQ1" {
            return Err(TransferError::Truncated);
        }
        let index = u16::from_be_bytes([bytes[4], bytes[5]]);
        let count = u16::from_be_bytes([bytes[6], bytes[7]]);
        let len = u16::from_be_bytes([bytes[8], bytes[9]]) as usize;
        if bytes.len() != 10 + len || len > PAYLOAD || count == 0 || index >= count {
            return Err(TransferError::Truncated);
        }
        Ok(Self {
            index,
            count,
            payload: bytes[10..].to_vec(),
        })
    }
}

pub fn chunk_state(state: &[u8]) -> Result<Vec<StateChunk>, TransferError> {
    if state.is_empty() {
        return Err(TransferError::Empty);
    }
    let count = state.len().div_ceil(PAYLOAD);
    if count > u16::MAX as usize {
        return Err(TransferError::Truncated);
    }
    let mut out = Vec::with_capacity(count);
    for (index, payload) in state.chunks(PAYLOAD).enumerate() {
        out.push(StateChunk {
            index: index as u16,
            count: count as u16,
            payload: payload.to_vec(),
        });
    }
    Ok(out)
}

pub fn assemble(chunks: &[StateChunk]) -> Result<Vec<u8>, TransferError> {
    if chunks.is_empty() {
        return Err(TransferError::Empty);
    }
    let count = chunks[0].count;
    if chunks.iter().any(|chunk| chunk.count != count) {
        return Err(TransferError::Gap);
    }
    let mut ordered: Vec<Option<&[u8]>> = vec![None; count as usize];
    for chunk in chunks {
        let slot = ordered.get_mut(chunk.index as usize).ok_or(TransferError::Gap)?;
        if slot.is_some() {
            return Err(TransferError::Gap);
        }
        *slot = Some(chunk.payload.as_slice());
    }
    let mut out = Vec::new();
    for slot in ordered {
        let Some(payload) = slot else {
            return Err(TransferError::Gap);
        };
        out.extend_from_slice(payload);
    }
    Ok(out)
}

/// The bytes a QR sequence carries for one state. The header is separate.
pub fn state_chunks(state: &State) -> Result<Vec<StateChunk>, TransferError> {
    chunk_state(&keymorph_core::map::canonical_state_bytes(state))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_roundtrip_does_not_contain_the_state() {
        let header = Header {
            version: 1,
            conv: [4u8; 16],
            holder: 1,
            members: vec![MemberCard {
                public_key: [9u8; 32],
                mailbox_id: [8u8; 16],
            }],
        };
        let bytes = header.encode();
        assert!(!bytes.windows(4).any(|window| window == b"KMQ1"));
        assert_eq!(Header::decode(&bytes).unwrap(), header);
    }

    #[test]
    fn state_chunks_roundtrip_and_a_gap_fails() {
        let state = vec![7u8; PAYLOAD * 2 + 3];
        let chunks = chunk_state(&state).unwrap();
        assert_eq!(chunks.len(), 3);
        assert_eq!(assemble(&chunks).unwrap(), state);
        let encoded: Vec<Vec<u8>> = chunks.iter().map(StateChunk::encode).collect();
        let decoded: Vec<StateChunk> = encoded.iter().map(|b| StateChunk::decode(b).unwrap()).collect();
        assert_eq!(assemble(&decoded).unwrap(), state);
        assert!(assemble(&decoded[..2]).is_err());
    }

    #[test]
    fn shells_keep_capture_cover_and_backup_exclusion() {
        let android = include_str!("../../app-android/app/src/main/java/org/keymorph/app/MainActivity.kt");
        let manifest = include_str!("../../app-android/app/src/main/AndroidManifest.xml");
        let rules = include_str!("../../app-android/app/src/main/res/xml/data_extraction_rules.xml");
        let ios = include_str!("../../app-ios/KeyMorph/ConversationView.swift");
        let cover = include_str!("../../app-ios/KeyMorph/CaptureCover.swift");
        let backup = include_str!("../../app-ios/KeyMorph/BackupExclusion.swift");
        assert!(android.contains("FLAG_SECURE"));
        assert!(android.contains("setFlags"));
        assert!(android.contains("setFilterTouchesWhenObscured"));
        assert!(manifest.contains("allowBackup=\"false\""));
        assert!(rules.contains("cloud-backup"));
        assert!(ios.contains("isSecureTextEntry"));
        assert!(ios.contains("textSelection(.disabled)"));
        assert!(cover.contains("sceneWillResignActive"));
        assert!(cover.contains("userDidTakeScreenshotNotification"));
        assert!(cover.contains("isCaptured"));
        assert!(backup.contains("isExcludedFromBackup"));
        assert!(!android.contains("gaze"));
        assert!(!ios.contains("gaze"));
        assert!(!android.contains("256-bit"));
    }
}
