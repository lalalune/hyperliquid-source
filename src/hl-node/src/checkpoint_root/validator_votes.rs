//! Slot 39 (0x35c41c0). Outer keys at 0x459d000, nested keys at 0x43d10f0.
mod nested;
pub(super) use nested::decode as nested_key;

use super::{
    Stream, group,
    signature_trackers::{Collection, Reader},
    with_unit, word_leaf,
};
use node115_abci::abci_hash::{ReductionNode, ReductionRow, blake3_hash};
use std::collections::{BTreeMap, BTreeSet};

fn word(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}

fn empty_leaf() -> ReductionNode {
    ReductionNode::Leaf(blake3_hash(&[]))
}

fn text<'a>(reader: &mut Reader<'a>, b: &[u8], out: &mut Stream) -> Option<&'a [u8]> {
    let bytes = reader.vector(b, 1)?;
    std::str::from_utf8(bytes).ok()?;
    out.word(bytes.len() as u64);
    out.append(bytes);
    Some(bytes)
}

fn keys(reader: &mut Reader<'_>, rows: &[&[u8]]) -> Option<ReductionNode> {
    let mut columns: [Stream; 16] = std::array::from_fn(|_| Stream::new());
    let mut seen = BTreeSet::new();
    let mut payloads = Vec::new();
    for b in rows {
        // A leading word below the outer niche selects child 9. The
        // 176-byte payload includes that word. The otherwise unused
        // explicit tag 5 remains invalid.
        let Some(tag) = word(b, 0).checked_sub((1u64 << 63) + 13) else {
            payloads.push(nested::decode(reader, b)?);
            columns[15].word(5);
            continue;
        };
        // Check uniqueness on the selected fields, ignoring both
        // the spare bytes and the caller's allocation identifiers.
        let parts = match tag {
            0 => (text(reader, &b[8..32], &mut columns[0])?, &b[0..0]),
            1 => {
                columns[1].append(&b[9..29]);
                columns[2].append(&b[8..9]);
                (&b[8..29], &b[0..0])
            }
            2..=4 => {
                let start = 2 * tag as usize - 1;
                let name = text(reader, &b[8..32], &mut columns[start])?;
                let other = if tag == 2 { &b[32..52] } else { &b[32..33] };
                columns[start + 1].append(other);
                (name, other)
            }
            6 => {
                columns[10].append(&b[8..16]);
                for (column, address) in columns[11..15].iter_mut().zip(b[16..96].chunks_exact(20))
                {
                    column.append(address);
                }
                (&b[8..96], &b[0..0])
            }
            _ => return None,
        };
        if !seen.insert((tag, parts)) {
            return None;
        }
        columns[15].word(tag);
    }
    let mut children = columns.map(Stream::finish);
    if !payloads.is_empty() {
        children[9] = Some(node115_abci::abci_hash::validator_vote_key::reduce(
            &payloads,
        )?);
    }
    Some(group(children))
}

// Both levels of the record collection have a zero-sized key. A
// nonempty visit initializes this stream once without writing bytes.
fn grouped<'a>(
    reader: &mut Reader<'a>,
    rows: &[&[u8]],
    at: usize,
    layout: Collection,
    reduce: impl FnOnce(&mut Reader<'a>, &[&'a [u8]]) -> Option<ReductionNode>,
) -> Option<ReductionNode> {
    let mut counts = Stream::new();
    let mut entries = Vec::new();
    for b in rows {
        let field = &b[at..at + 32];
        counts.append(&field[24..32]);
        entries.extend(layout.rows(reader, field)?.into_iter().map(|(_, v)| v));
    }
    let (unit, values) = if entries.is_empty() {
        (None, None)
    } else {
        (Some(empty_leaf()), Some(reduce(reader, &entries)?))
    };
    Some(group([unit, values, counts.finish()]))
}

// The 20-byte member collections use unit values. The 32-byte
// collection has the same address keys but quantity values at +24.
fn addresses(
    reader: &mut Reader<'_>,
    rows: &[&[u8]],
    at: usize,
    layout: Collection,
) -> Option<ReductionNode> {
    let mut keys = Stream::new();
    let mut data = Stream::new();
    let mut lengths = Stream::new();
    for b in rows {
        let field = &b[at..at + 32];
        lengths.append(&field[24..32]);
        let mut seen = BTreeSet::new();
        for (key, value) in layout.rows(reader, field)? {
            if !seen.insert(key) {
                return None;
            }
            keys.append(key);
            data.append(value);
        }
    }
    let values = if matches!(layout, Collection::Balances) {
        with_unit(data.finish())
    } else {
        data.finish()
    };
    Some(group([keys.finish(), values, lengths.finish()]))
}

fn pairs(reader: &mut Reader<'_>, rows: &[&[u8]]) -> Option<ReductionNode> {
    let left = addresses(reader, rows, 0, Collection::Addresses)?;
    let right = addresses(reader, rows, 32, Collection::Addresses)?;
    Some(group([Some(left), Some(right)]))
}

fn groups(reader: &mut Reader<'_>, rows: &[&[u8]]) -> Option<ReductionNode> {
    let mut tags = Stream::new();
    let mut unit = Stream::new();
    for b in rows {
        match b[32] {
            0 => unit.append(&[]),
            1 => {}
            _ => return None,
        }
        tags.word(u64::from(b[32]));
    }
    let kind = group([unit.finish(), tags.finish()]);
    let sets = grouped(reader, rows, 0, Collection::Pairs, pairs)?;
    Some(group([Some(kind), Some(sets)]))
}

fn doubles(rows: &[&[u8]], at: usize) -> ReductionNode {
    let mut left = Stream::new();
    let mut right = Stream::new();
    for b in rows {
        left.append(&b[at..at + 8]);
        right.append(&b[at + 8..at + 16]);
    }
    group([left.finish(), right.finish(), Some(empty_leaf())])
}

fn values(reader: &mut Reader<'_>, rows: &[&[u8]]) -> Option<ReductionNode> {
    let mut times = Stream::new();
    let mut names = Stream::new();
    let mut flags = Stream::new();
    let mut totals = Stream::new();
    for b in rows {
        times.time(&b[112..124]);
        text(reader, b, &mut names)?;
        flags.append(&b[124..125]);
        totals.append(&b[104..112]);
    }
    let records = grouped(reader, rows, 24, Collection::Groups, groups)?;
    let payload = group([names.finish(), Some(doubles(rows, 56)), Some(records)]);
    let balances = addresses(reader, rows, 72, Collection::Balances)?;
    let last = group([Some(balances), totals.finish()]);
    Some(group([
        times.finish(),
        Some(payload),
        flags.finish(),
        Some(last),
    ]))
}

pub(super) fn rows(image: &[u8], inputs: &BTreeMap<u64, &[u8]>) -> Option<ReductionRow> {
    let b = &image[0x4058..0x40a0];
    let mut reader = Reader::new(inputs);
    let rows = Collection::Votes.rows(&mut reader, &b[..32])?;
    let mut children: [Option<ReductionNode>; 3] = [None, None, Some(word_leaf(rows.len() as u64))];
    if !rows.is_empty() {
        let (ids, entries): (Vec<_>, Vec<_>) = rows.into_iter().unzip();
        children[0] = Some(keys(&mut reader, &ids)?);
        children[1] = Some(values(&mut reader, &entries)?);
    }
    let interval = group([Some(word_leaf(word(b, 40))), Some(word_leaf(word(b, 32)))]);
    let flag = ReductionNode::Leaf(blake3_hash(&b[64..65]));
    Some(ReductionRow {
        index: 39,
        value: group([
            Some(interval),
            Some(group(children)),
            Some(flag),
            Some(doubles(&[b], 48)),
        ]),
    })
}
