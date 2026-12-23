//! Slot 41. Only complete action layouts are accepted. The tag stream
//! uses logical variant indices. Low words select a shared VTG payload.
mod action68;
mod collections;
mod optional;
mod records;
mod sparse;
use super::{
    Stream, group,
    signature_trackers::{Collection, Reader},
    vtg::{field, p_value},
    word_leaf,
};
use node115_abci::abci_hash::{
    ReductionNode, ReductionRow,
    vtg_tracker::{PFieldKind, reduce_field_lists, reduce_p_values},
};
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

// The list runners consume one field per record per column. Some
// descriptors wrap the list of a single field in another branch.
fn lists<const N: usize>(
    reader: &mut Reader<'_>,
    rows: &[&[u8]],
    layout: [(usize, PFieldKind); N],
) -> Option<ReductionNode> {
    let kinds = layout.map(|(_, kind)| kind);
    reduce_field_lists(
        kinds,
        rows.iter().map(|raw| {
            layout.map(|(at, kind)| {
                let b = raw.get(at..at + kind.size()?)?;
                field(reader, kind, b)
            })
        }),
    )
}

fn buffers(reader: &mut Reader<'_>, rows: &[&[u8]], variant: u64) -> Option<ReductionNode> {
    use PFieldKind::*;
    match variant {
        1 => lists(
            reader,
            rows,
            [
                (24, Raw32),
                (84, U8),
                (64, Address),
                (0, OptionBytes),
                (56, Raw8),
            ],
        ),
        6 | 8 | 15 | 19 | 22 | 26 => lists(reader, rows, [(0, Bytes)]),
        7 => lists(
            reader,
            rows,
            [
                (16, Bytes),
                (40, Bytes),
                (64, U64),
                (72, Raw8),
                (0, OptionU64),
            ],
        ),
        29 => lists(
            reader,
            rows,
            [
                (72, Raw32),
                (112, U8),
                (0, Bytes),
                (24, Bytes),
                (48, Bytes),
                (104, Raw8),
            ],
        ),
        31 => lists(reader, rows, [(24, Address), (0, OptionBytes)]),
        33 => lists(
            reader,
            rows,
            [(48, Address), (68, U8), (0, Bytes), (24, Bytes)],
        ),
        38 => lists(reader, rows, [(24, Raw4), (0, Bytes)]),
        40 | 48 => lists(
            reader,
            rows,
            [(48, Raw32), (88, U8), (0, Bytes), (24, Bytes), (80, Raw8)],
        ),
        49 => lists(
            reader,
            rows,
            [
                (48, Raw32),
                (88, U8),
                (0, Bytes),
                (24, Bytes),
                (89, Tag4),
                (80, Raw8),
            ],
        ),
        51 => lists(
            reader,
            rows,
            [(24, Raw32), (65, U8), (0, Bytes), (64, U8), (56, Raw8)],
        ),
        53 => lists(
            reader,
            rows,
            [(24, Raw32), (64, U8), (0, Bytes), (56, Raw8)],
        ),
        54 => lists(
            reader,
            rows,
            [(24, Raw32), (84, U8), (0, Bytes), (64, Address), (56, Raw8)],
        ),
        55 => lists(
            reader,
            rows,
            [(0, Bytes), (24, Bytes), (48, Bytes), (72, Bytes)],
        ),
        69 => lists(
            reader,
            rows,
            [
                (144, Raw32),
                (184, U8),
                (0, Bytes),
                (24, Bytes),
                (48, Bytes),
                (72, Bytes),
                (96, Bytes),
                (120, Bytes),
                (176, Raw8),
            ],
        ),
        74 => lists(reader, rows, [(32, Tag4), (24, U64), (0, OptionBytes)]),
        80 => lists(reader, rows, [(40, U64), (16, Bytes), (0, OptionU64)]),
        81 => lists(
            reader,
            rows,
            [
                (0, Bytes),
                (24, Bytes),
                (48, Bytes),
                (72, Bytes),
                (96, Bytes),
                (120, Bytes),
                (144, Raw8),
            ],
        ),
        82 => lists(reader, rows, [(0, Bytes), (24, U64), (32, U8)]),
        88 => {
            // 0x4436c80 uses the opposite tag convention to OptionBytes.
            let mut data = Stream::new();
            let mut tags = Stream::new();
            for b in rows {
                let absent = word(b, 0) == 1 << 63;
                tags.word(u64::from(absent));
                if !absent {
                    let bytes = reader.vector(b, 1)?;
                    data.word(bytes.len() as u64);
                    data.append(bytes);
                }
            }
            Some(group([data.finish(), tags.finish()]))
        }
        _ => None,
    }
}

fn ordinal(rows: &[&[u8]], at: usize, count: u8) -> Option<ReductionNode> {
    let mut tags = Stream::new();
    for row in rows {
        if row[at] >= count {
            return None;
        }
        tags.word(u64::from(row[at]));
    }
    Some(group([tags.finish()]))
}

fn tagged(reader: &mut Reader<'_>, rows: &[&[u8]], variant: u64) -> Option<ReductionNode> {
    use PFieldKind::*;
    let value = match variant {
        23 => lists(reader, rows, [(0, OptionAddress)])?,
        43 => {
            if rows.iter().any(|b| b[0] > 2 || b[1] > 2) {
                return None;
            }
            lists(reader, rows, [(2, Address), (0, OptionU8), (1, OptionU8)])?
        }
        45 | 83 => {
            // 0x41f9cc0 (83) wraps the same branch visited at 0x459c680 (45).
            let [address, word] = columns(rows, [(72, 20), (0, 8)]);
            let [first, second, third, last] = columns(rows, [(8, 8), (16, 8), (24, 8), (32, 32)]);
            let detail = group([first, second, Some(ordinal(rows, 64, 6)?), third, last]);
            let branch = group([address, word, Some(detail)]);
            if variant == 83 {
                group([Some(branch)])
            } else {
                branch
            }
        }
        50 => lists(
            reader,
            rows,
            [(0, Raw32), (72, U8), (32, Raw32), (73, Tag3), (64, Raw8)],
        )?,
        56 => lists(reader, rows, [(24, Tag4), (16, U64), (0, OptionU64)])?,
        60 => {
            let mut addresses = Stream::new();
            let mut times = Stream::new();
            let mut tags = Stream::new();
            for row in rows {
                match row[0] {
                    0 | 1 => {}
                    2 => {
                        addresses.append(&row[1..21]);
                        times.time(&row[24..36]);
                    }
                    _ => return None,
                }
                tags.word(u64::from(row[0]));
            }
            group([addresses.finish(), times.finish(), tags.finish()])
        }
        66 => lists(reader, rows, [(0, U64), (8, OptionAddress)])?,
        67 => {
            let [value] = columns(rows, [(16, 8)]);
            let mut data = Stream::new();
            let mut tags = Stream::new();
            for row in rows {
                let tag = word(row, 0);
                match tag {
                    0 => data.append(&row[8..16]),
                    1 | 2 => {}
                    _ => return None,
                }
                tags.word(tag);
            }
            group([value, Some(group([data.finish(), tags.finish()]))])
        }
        71 => lists(
            reader,
            rows,
            [
                (48, Address),
                (68, OptionAddress),
                (0, OptionU64),
                (16, OptionU64),
                (32, U64),
                (40, U64),
            ],
        )?,
        77 => {
            let [raw, flag, address, last] = columns(rows, [(0, 32), (61, 1), (40, 20), (32, 8)]);
            group([raw, flag, address, Some(ordinal(rows, 60, 5)?), last])
        }
        78 => group([Some(ordinal(rows, 0, 5)?)]),
        _ => return None,
    };
    Some(value)
}

// 0x450eda0 walks a native set. Within each record 0x3b69e10
// visits one word and two addresses in that order.
fn record_sets(reader: &mut Reader<'_>, rows: &[&[u8]]) -> Option<ReductionNode> {
    let mut counts = Stream::new();
    let mut records = Vec::new();
    for row in rows {
        let entries = Collection::ActionRecords.rows(reader, row)?;
        let mut seen = BTreeSet::new();
        for (record, _) in entries {
            if !seen.insert(record) {
                return None;
            }
            records.push(record);
        }
        counts.append(&row[16..24]);
    }
    let values =
        (!records.is_empty()).then(|| group(columns(&records, [(0, 8), (8, 20), (28, 20)])));
    let set = group([values, counts.finish()]);
    let [word] = columns(rows, [(24, 8)]);
    Some(group([Some(set), word]))
}

// 0x153e250 hashes the stored fields. Seven bytes of tail padding
// in each 72-byte record do not enter the streams.
fn signatures(rows: &[&[u8]], at: usize) -> ReductionNode {
    group(columns(rows, [(at, 32), (at + 32, 32), (at + 64, 1)]))
}

fn payload(reader: &mut Reader<'_>, variant: u64, rows: &[&[u8]]) -> Option<ReductionNode> {
    let value = match variant {
        0 | 5 | 64 | 72 => ReductionNode::Nested(vec![]),
        16 => {
            let [raw, wide, address, word] =
                columns(rows, [(64, 32), (0, 64), (176, 20), (168, 8)]);
            group([raw, wide, address, Some(signatures(rows, 96)), word])
        }
        30 => group([Some(record_sets(reader, rows)?), Some(signatures(rows, 32))]),
        41 => {
            let [first, second, value, word] = columns(rows, [(88, 20), (108, 20), (0, 8), (8, 8)]);
            group([first, second, value, word, Some(signatures(rows, 16))])
        }
        46 => group([Some(record_sets(reader, rows)?)]),
        86 | 87 => {
            let [word, raw] = columns(rows, [(32, 8), (0, 32)]);
            group([word, raw, Some(signatures(rows, 40))])
        }
        // 0x44f51a0 also handles the first field of VTG P index 0x27.
        17 => optional::column(reader, rows, 0, PFieldKind::ThreeWay)??,
        75 => {
            use PFieldKind::*;
            lists(
                reader,
                rows,
                [
                    (128, Raw32),
                    (181, U8),
                    (0, Bytes),
                    (24, Bytes),
                    (48, Bytes),
                    (72, Bytes),
                    (180, Tag2),
                    (176, Raw4),
                    (160, U64),
                    (96, Bytes),
                    (168, Raw8),
                ],
            )?
        }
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
        23 | 43 | 45 | 50 | 56 | 60 | 66 | 67 | 71 | 77 | 78 | 83 => {
            return tagged(reader, rows, variant);
        }
        3 | 4 | 9 | 10 | 13 => return collections::payload(reader, rows, variant),
        24 | 25 | 36 | 79 | 89 => return optional::payload(reader, rows, variant),
        2 | 12 | 14 => return records::payload(reader, rows, variant),
        // The same nested visitor (0x43d10f0) occurs at child 9
        // of 0x459d000 and child 1 of 0x45028a0.
        21 => optional::column(reader, rows, 0, PFieldKind::OuterVote)??,
        90 => lists(
            reader,
            rows,
            [(0, PFieldKind::Bytes), (24, PFieldKind::InnerVote)],
        )?,
        27 => return sparse::sixteen(reader, rows),
        68 => return action68::payload(reader, rows),
        _ => return buffers(reader, rows, variant),
    };
    Some(value)
}

// 0x3b84b80 loads one pointer and tail-calls 0x3714e60. This
// ceiling bounds local compact input decoding and subsequent recursive
// encoding. No corresponding native depth limit is established.
const MAX_ACTION_INDIRECTIONS: usize = 32;

fn boxed(reader: &mut Reader<'_>, rows: &[&[u8]], depth: usize) -> Option<ReductionNode> {
    if depth >= MAX_ACTION_INDIRECTIONS {
        return None;
    }
    let mut counts = Stream::new();
    let mut records = Vec::new();
    let mut nested = Vec::new();
    for row in rows {
        records.extend(reader.vector(row, 72)?.chunks_exact(72));
        counts.append(&row[16..24]);
        nested.push(reader.buffer(word(row, 24), 240)?);
    }
    let values = (!records.is_empty()).then(|| signatures(&records, 0));
    let list = group([values, counts.finish()]);
    let [raw, a, b] = columns(rows, [(72, 32), (32, 20), (52, 20)]);
    let detail = group([a, b, Some(actions(reader, &nested, depth + 1)?)]);
    Some(group([raw, Some(list), Some(detail)]))
}

fn actions(reader: &mut Reader<'_>, rows: &[&[u8]], depth: usize) -> Option<ReductionNode> {
    let mut variants: BTreeMap<u64, Vec<&[u8]>> = BTreeMap::new();
    let mut tags = Stream::new();
    for b in rows {
        // 0x3714e60 passes the entire 240-byte value for child 20.
        // Other data-bearing children skip the resident word.
        let index = word(b, 0).checked_sub(0x86).unwrap_or(20);
        let start = if index == 20 { 0 } else { 8 };
        if index >= 92 {
            return None;
        }
        variants.entry(index).or_default().push(&b[start..240]);
        tags.word(index);
    }
    let mut children = Vec::new();
    for (index, members) in variants {
        children.push(ReductionRow {
            index,
            value: if index == 52 {
                boxed(reader, &members, depth)?
            } else {
                payload(reader, index, &members)?
            },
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
    let inputs = rows.iter().map(|b| &b[16..256]).collect::<Vec<_>>();
    Some(group([
        address,
        Some(actions(reader, &inputs, 0)?),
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
