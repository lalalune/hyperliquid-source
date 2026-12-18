//! Slot 41. Only the complete, explicitly selected action layouts in
//! RE-009-i11359-compact-action-delayer are accepted. The enum tag stream
//! uses logical variant indices rather than the resident discriminants.
use super::{Stream, group, signature_trackers::Reader, word_leaf};
use node115_abci::abci_hash::{ReductionNode, ReductionRow};
use std::collections::{BTreeMap, BTreeSet};

fn word(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}

fn columns<const N: usize>(
    rows: &[&[u8]],
    ranges: [(usize, usize); N],
) -> [Option<ReductionNode>; N] {
    ranges.map(|(at, width)| {
        let mut stream = Stream::new();
        for b in rows {
            stream.append(&b[at..at + width]);
        }
        stream.finish()
    })
}

fn option_words(rows: &[&[u8]]) -> Option<ReductionNode> {
    let mut data = Stream::new();
    let mut tags = Stream::new();
    for b in rows {
        match u32::from_le_bytes(b[..4].try_into().ok()?) {
            0 => tags.word(0),
            1 => {
                tags.word(1);
                data.append(&b[8..16]);
            }
            _ => return None,
        }
    }
    Some(group([data.finish(), tags.finish()]))
}

fn payload(variant: u64, rows: &[&[u8]]) -> Option<ReductionNode> {
    let value = match variant {
        18 => group([Some(option_words(rows)?)]),
        28 => {
            let mut zeros = Stream::new();
            for _ in rows {
                zeros.word(0);
            }
            let [byte] = columns(rows, [(0, 1)]);
            group([byte, zeros.finish()])
        }
        35 => group(columns(rows, [(8, 4), (0, 8)])),
        37 => group(columns(rows, [(8, 4), (12, 1), (0, 8)])),
        39 => group(columns(rows, [(4, 4), (8, 1), (0, 4)])),
        59 => group(columns(rows, [(0, 8), (8, 1)])),
        65 => {
            let mut flags = Stream::new();
            let mut tags = Stream::new();
            for b in rows {
                match b[0] {
                    2 => tags.word(0),
                    v @ 0..=1 => {
                        tags.word(1);
                        flags.append(&[v]);
                    }
                    _ => return None,
                }
            }
            group([Some(group([flags.finish(), tags.finish()]))])
        }
        84 => {
            let [value] = columns(rows, [(0, 8)]);
            let mut tags = Stream::new();
            for b in rows {
                if b[8] > 1 {
                    return None;
                }
                tags.word(u64::from(b[8]));
            }
            group([value, Some(group([tags.finish()]))])
        }
        91 => group(columns(rows, [(0, 8)])),
        _ => return None,
    };
    Some(value)
}

fn actions(rows: &[&[u8]]) -> Option<ReductionNode> {
    let mut variants: BTreeMap<u64, Vec<&[u8]>> = BTreeMap::new();
    let mut tags = Stream::new();
    for b in rows {
        // The native fallback for smaller tags is variant 20, which
        // has no supported payload here. It must stay unavailable.
        let index = word(b, 16).checked_sub(0x86)?;
        if index >= 92 {
            return None;
        }
        variants.entry(index).or_default().push(&b[24..256]);
        tags.word(index);
    }
    let mut children = Vec::new();
    for (index, members) in variants {
        children.push(ReductionRow {
            index,
            value: payload(index, &members)?,
        });
    }
    children.push(ReductionRow {
        index: 92,
        value: tags.finish()?,
    });
    Some(ReductionNode::Nested(children))
}

fn delayed(rows: &[&[u8]]) -> Option<ReductionNode> {
    let [address, first, second, byte] = columns(rows, [(272, 20), (256, 8), (264, 8), (292, 1)]);
    let mut wide = Stream::new();
    let mut short = Stream::new();
    let mut tags = Stream::new();
    for b in rows {
        match b[293] {
            0 => wide.append(&b[294..326]),
            1 => short.append(&b[294..314]),
            _ => return None,
        }
        tags.word(u64::from(b[293]));
    }
    let source = group([wide.finish(), short.finish(), tags.finish()]);
    Some(group([
        address,
        Some(actions(rows)?),
        Some(group([first, second])),
        byte,
        Some(option_words(rows)?),
        Some(source),
    ]))
}

fn schedule(reader: &mut Reader<'_>, field: &[u8]) -> Option<ReductionNode> {
    let mut keys = Stream::new();
    let mut seen = BTreeSet::new();
    let mut counts = Stream::new();
    let mut entries = Vec::new();
    for row in reader.records(field, 40)? {
        if !seen.insert(&row[..12]) {
            return None;
        }
        keys.time(&row[..12]);
        counts.append(&row[32..40]);
        entries.extend(reader.vector(&row[16..40], 328)?.chunks_exact(328));
    }
    let records = if entries.is_empty() {
        None
    } else {
        Some(delayed(&entries)?)
    };
    let lists = counts.finish().map(|n| group([records, Some(n)]));
    Some(group([
        keys.finish(),
        lists,
        Some(word_leaf(word(field, 24))),
    ]))
}

fn addresses(reader: &mut Reader<'_>, field: &[u8], timed: bool) -> Option<ReductionNode> {
    let mut keys = Stream::new();
    let mut seen = BTreeSet::new();
    let mut values = Stream::new();
    for b in reader.records(field, 32)? {
        if !seen.insert(&b[..20]) {
            return None;
        }
        keys.append(&b[..20]);
        if timed {
            values.time(&b[20..32]);
        } else {
            values.append(&b[24..32]);
        }
    }
    Some(group([
        keys.finish(),
        values.finish(),
        Some(word_leaf(word(field, 24))),
    ]))
}

pub(super) fn rows(image: &[u8], inputs: &BTreeMap<u64, &[u8]>) -> Option<ReductionRow> {
    let b = &image[0x40c0..0x4138];
    let mut r = Reader::new(inputs);
    Some(ReductionRow {
        index: 41,
        value: group([
            Some(schedule(&mut r, &b[..32])?),
            Some(addresses(&mut r, &b[32..64], false)?),
            Some(addresses(&mut r, &b[64..96], true)?),
            Some(word_leaf(word(b, 96))),
            Some(word_leaf(word(b, 104))),
            Some(word_leaf(word(b, 112))),
        ]),
    })
}
