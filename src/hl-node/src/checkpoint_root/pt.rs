//! Slot 53 at +0x3858. See RE-009-i11359-compact-pt for the visitor
//! order. In particular, the two packed 5-byte options use nested
//! (dword, zero qword) payloads, not flat dwords or unit markers.
use super::{Stream, group, optional, signature_trackers::Reader, with_unit, word_leaf};
use node115_abci::abci_hash::{ReductionNode, ReductionRow, blake3_hash};
use std::collections::{BTreeMap, BTreeSet};

fn word(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}

fn flag(b: &[u8]) -> Option<bool> {
    match u32::from_le_bytes(b[..4].try_into().ok()?) {
        0 => Some(false),
        1 => Some(true),
        _ => None,
    }
}

fn packed(entries: &[u8], at: usize) -> Option<ReductionNode> {
    let mut tags = Stream::new();
    let mut data = Stream::new();
    let mut zeros = Stream::new();
    for b in entries.chunks_exact(80) {
        match b[at] {
            0 => tags.word(0),
            1 => {
                tags.word(1);
                data.append(&b[at + 1..at + 5]);
                zeros.word(0);
            }
            _ => return None,
        }
    }
    let payload = data
        .finish()
        .map(|data| group([Some(data), zeros.finish()]));
    Some(group([payload, tags.finish()]))
}

fn records(entries: &[u8]) -> Option<ReductionNode> {
    let mut columns: [Stream; 6] = std::array::from_fn(|_| Stream::new());
    let mut tags = Stream::new();
    let mut data = Stream::new();
    for b in entries.chunks_exact(80) {
        for (column, offset) in columns.iter_mut().zip([24, 16, 40, 48, 32, 56]) {
            column.append(&b[offset..offset + 8]);
        }
        let present = flag(b)?;
        tags.word(u64::from(present));
        if present {
            data.append(&b[8..16]);
        }
    }
    let [a, b, c, d, e, f] = columns.map(Stream::finish);
    let pair = group([a, b]);
    let amount = group([with_unit(data.finish()), tags.finish()]);
    let main = group([Some(pair), with_unit(c), Some(amount), d, e, with_unit(f)]);
    Some(group([
        Some(main),
        Some(packed(entries, 64)?),
        Some(packed(entries, 69)?),
    ]))
}

fn vector(reader: &mut Reader<'_>, field: &[u8]) -> Option<ReductionNode> {
    let capacity = word(field, 0);
    if capacity == 1 << 63 {
        return Some(optional(None));
    }
    let len = word(field, 16);
    if capacity > i64::MAX as u64 || len > capacity {
        return None;
    }
    let entries = reader.vector(field, 80)?;
    let values = if len == 0 {
        None
    } else {
        Some(records(entries)?)
    };
    Some(optional(Some(group([values, Some(word_leaf(len))]))))
}

fn dense(reader: &mut Reader<'_>, field: &[u8]) -> Option<ReductionNode> {
    let n = word(field, 48);
    if word(field, 16) != n {
        return None;
    }
    let mut keys = Stream::new();
    let mut seen = BTreeSet::new();
    let mut columns: [Stream; 4] = std::array::from_fn(|_| Stream::new());
    for b in reader.vector(field, 64)?.chunks_exact(64) {
        if !seen.insert(&b[40..60]) {
            return None;
        }
        keys.append(&b[40..60]);
        for (column, bytes) in columns.iter_mut().zip(b[..32].chunks_exact(8)) {
            column.append(bytes);
        }
    }
    let values = (n != 0).then(|| group(columns.map(|s| with_unit(s.finish()))));
    Some(group([keys.finish(), values, Some(word_leaf(n))]))
}

fn settings(b: &[u8]) -> Option<ReductionNode> {
    let option = |at: usize| {
        Some(optional(
            flag(&b[at..])?.then(|| word_leaf(word(b, at + 8))),
        ))
    };
    Some(group([
        Some(word_leaf(word(b, 32))),
        Some(word_leaf(word(b, 40))),
        Some(word_leaf(word(b, 48))),
        Some(option(0)?),
        Some(ReductionNode::Leaf(blake3_hash(&b[56..57]))),
        Some(option(16)?),
    ]))
}

pub(super) fn rows(image: &[u8], inputs: &BTreeMap<u64, &[u8]>) -> Option<ReductionRow> {
    let b = &image[0x3858..0x3908];
    let mut reader = Reader::new(inputs);
    let values = vector(&mut reader, &b[136..160])?;
    let wrapped = group([Some(word_leaf(word(b, 160)))]);
    let map = dense(&mut reader, &b[64..136])?;
    let config = settings(&b[..64])?;
    let amount = with_unit(Some(word_leaf(word(b, 168))));
    Some(ReductionRow {
        index: 53,
        value: group([Some(values), Some(wrapped), Some(map), Some(config), amount]),
    })
}
