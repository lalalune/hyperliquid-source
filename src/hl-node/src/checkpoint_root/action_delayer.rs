//! Slot 41. Only complete action layouts are accepted. The tag stream
//! uses logical variant indices. Low words select a shared VTG payload.
use super::{
    Stream, group,
    signature_trackers::{Collection, Reader},
    vtg::p_value,
    word_leaf,
};
use node115_abci::abci_hash::{ReductionNode, ReductionRow, vtg_tracker::reduce_p_values};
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

fn payload(reader: &mut Reader<'_>, variant: u64, rows: &[&[u8]]) -> Option<ReductionNode> {
    let value = match variant {
        0 | 5 | 64 | 72 => ReductionNode::Nested(vec![]),
        20 => {
            let values = rows
                .iter()
                .map(|b| p_value(reader, b))
                .collect::<Option<Vec<_>>>()?;
            reduce_p_values(&values)
        }
        18 => group([Some(option_words(rows)?)]),
        28 => {
            let mut zeros = Stream::new();
            for _ in rows {
                zeros.word(0);
            }
            let [byte] = columns(rows, [(0, 1)]);
            group([byte, zeros.finish()])
        }
        // The field-list runners append one value per occurrence in
        // descriptor order. Offsets exclude the eight-byte action word.
        11 | 73 | 76 => group(columns(
            rows,
            [(0, 32), (60, 1), (40, 20), (61, 1), (32, 8)],
        )),
        32 | 44 => group(columns(rows, [(8, 20), (28, 1), (0, 8)])),
        34 => group(columns(
            rows,
            [(0, 32), (68, 1), (48, 20), (32, 8), (69, 1), (40, 8)],
        )),
        42 | 58 => group(columns(rows, [(8, 20), (0, 8)])),
        47 => group(columns(
            rows,
            [(48, 20), (68, 20), (32, 8), (40, 8), (0, 32)],
        )),
        57 => group(columns(rows, [(16, 20), (0, 8), (8, 8)])),
        61 | 62 => group(columns(rows, [(0, 32), (48, 1), (32, 8), (40, 8)])),
        63 => group(columns(rows, [(0, 32), (40, 1), (41, 1), (32, 8)])),
        70 => group(columns(rows, [(0, 8), (8, 20)])),
        85 => group(columns(rows, [(0, 32), (60, 1), (40, 20), (32, 8)])),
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

fn actions(reader: &mut Reader<'_>, rows: &[&[u8]]) -> Option<ReductionNode> {
    let mut variants: BTreeMap<u64, Vec<&[u8]>> = BTreeMap::new();
    let mut tags = Stream::new();
    for b in rows {
        // 0x3714e60 passes the entire 240-byte value for child 20.
        // Other data-bearing children skip the resident word.
        let index = word(b, 16).checked_sub(0x86).unwrap_or(20);
        let start = if index == 20 { 16 } else { 24 };
        if index >= 92 {
            return None;
        }
        variants.entry(index).or_default().push(&b[start..256]);
        tags.word(index);
    }
    let mut children = Vec::new();
    for (index, members) in variants {
        children.push(ReductionRow {
            index,
            value: payload(reader, index, &members)?,
        });
    }
    children.push(ReductionRow {
        index: 92,
        value: tags.finish()?,
    });
    Some(ReductionNode::Nested(children))
}

fn delayed(reader: &mut Reader<'_>, rows: &[&[u8]]) -> Option<ReductionNode> {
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
        Some(actions(reader, rows)?),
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
    for (key, value) in Collection::Schedule.rows(reader, field)? {
        if !seen.insert(key) {
            return None;
        }
        keys.time(key);
        counts.append(&value[16..24]);
        entries.extend(reader.vector(value, 328)?.chunks_exact(328));
    }
    let records = if entries.is_empty() {
        None
    } else {
        Some(delayed(reader, &entries)?)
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
    let layout = if timed {
        Collection::AddressTimes
    } else {
        Collection::Balances
    };
    for (key, value) in layout.rows(reader, field)? {
        if !seen.insert(key) {
            return None;
        }
        keys.append(key);
        if timed {
            values.time(value);
        } else {
            values.append(value);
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
