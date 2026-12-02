//! One display function of the certified log.
//!
//! A `0x01` flushes any open chunk group, then emits its UTF-8 payload.
//! A `0x05` joins a group only when `count` matches and `seq` is the next
//! missing index. The first payload for a `(count, seq)` is kept. A later
//! duplicate does not replace it. An incomplete group is flushed when the
//! next frame is not its continuation, and again at the end of the log.
//! Chunk payloads are rendered as hex because they are raw bytes.

pub fn transcript(messages: &[Vec<u8>]) -> String {
    let mut out = String::new();
    let mut open: Option<Group> = None;
    for message in messages {
        if message.first() == Some(&0x01) {
            flush(&mut out, open.take());
            let text = message.get(1..).unwrap_or_default();
            let shown = String::from_utf8_lossy(text);
            out.push_str("T:");
            out.push_str(&shown);
            out.push('\n');
            continue;
        }
        if message.first() == Some(&0x05) && message.len() >= 10 {
            let seq = u32::from_be_bytes([message[1], message[2], message[3], message[4]]);
            let count = u32::from_be_bytes([message[5], message[6], message[7], message[8]]);
            let payload = message[9..].to_vec();
            if open.as_ref().is_some_and(|group| {
                group.count == count && group.parts.iter().any(|(s, _)| *s == seq)
            }) {
                // First payload for this (count, seq) wins.
                continue;
            }
            let append = open
                .as_ref()
                .is_some_and(|group| group.count == count && seq == group.next);
            if !append {
                flush(&mut out, open.take());
            }
            let group = open.get_or_insert_with(|| Group {
                count,
                next: 0,
                parts: Vec::new(),
            });
            if group.count == count && seq == group.next {
                group.parts.push((seq, payload));
                group.next = group.next.saturating_add(1);
                if u64::from(group.next) == u64::from(count) {
                    flush(&mut out, open.take());
                }
            }
            continue;
        }
        flush(&mut out, open.take());
    }
    flush(&mut out, open.take());
    out
}

struct Group {
    count: u32,
    next: u32,
    parts: Vec<(u32, Vec<u8>)>,
}

fn flush(out: &mut String, group: Option<Group>) {
    let Some(group) = group else {
        return;
    };
    for (seq, payload) in group.parts {
        out.push_str("P:");
        out.push_str(&count_str(group.count));
        out.push(':');
        out.push_str(&count_str(seq));
        out.push(':');
        for byte in payload {
            out.push_str(&format!("{byte:02x}"));
        }
        out.push('\n');
    }
}

fn count_str(n: u32) -> String {
    n.to_string()
}
