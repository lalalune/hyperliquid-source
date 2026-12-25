//! Slot 18. The outer vector and each of the two Address maps have
//! independent children. All rows within one map share their destinations.
use super::{
    Stream, group,
    signature_trackers::{Collection, Reader},
    with_unit, word_leaf,
};
use node115_abci::abci_hash::{ReductionNode, ReductionRow};
use std::collections::{BTreeMap, BTreeSet};

fn vector(reader: &mut Reader<'_>, field: &[u8]) -> Option<ReductionNode> {
    let records = reader.vector(field, 40)?;
    let mut clocks = Stream::new();
    let mut addresses = Stream::new();
    let mut words = Stream::new();
    for r in records.chunks_exact(40) {
        clocks.time(&r[8..20]);
        addresses.append(&r[20..40]);
        words.append(&r[..8]);
    }
    let values = clocks
        .finish()
        .map(|times| group([Some(times), addresses.finish(), words.finish()]));
    Some(group([
        values,
        Some(word_leaf((records.len() / 40) as u64)),
    ]))
}

// 0x5ab17d0. The third byte is an enum, not the same leaf shape
// as the two earlier byte writers. Zero at +24 suppresses only
// the quantity payload of the last child.
fn common(rows: &[&[u8]], offset: usize) -> Option<ReductionNode> {
    let mut streams: [Stream; 8] = std::array::from_fn(|_| Stream::new());
    for row in rows {
        let r = &row[offset..offset + 40];
        streams[0].append(&r[32..33]);
        streams[1].append(&r[33..34]);
        streams[2].append(&r[..8]);
        if r[34] > 1 {
            return None;
        }
        streams[3].word(u64::from(r[34]));
        streams[4].append(&r[8..16]);
        streams[5].append(&r[16..24]);
        let present = r[24..32] != [0; 8];
        if present {
            streams[6].append(&r[24..32]);
        }
        streams[7].word(u64::from(present));
    }
    let [a, b, c, side, qty, d, payload, tags] = streams.map(Stream::finish);
    Some(group([
        a,
        b,
        c,
        Some(group([side])),
        with_unit(qty),
        d,
        Some(group([with_unit(payload), tags])),
    ]))
}

fn column(rows: &[&[u8]], start: usize, width: usize) -> Option<ReductionNode> {
    let mut stream = Stream::new();
    for b in rows {
        stream.append(&b[start..start + width]);
    }
    stream.finish()
}

fn seven(rows: &[&[u8]]) -> Option<ReductionNode> {
    let mut times = Stream::new();
    for b in rows {
        times.time(&b[72..84]);
    }
    Some(group([
        column(rows, 84, 20),
        Some(common(rows, 0)?),
        column(rows, 40, 8),
        times.finish(),
        with_unit(column(rows, 48, 8)),
        with_unit(column(rows, 56, 8)),
        column(rows, 64, 8),
    ]))
}

fn four(rows: &[&[u8]]) -> Option<ReductionNode> {
    let pair = group([column(rows, 8, 1), with_unit(column(rows, 0, 8))]);
    Some(group([
        column(rows, 64, 20),
        Some(pair),
        Some(common(rows, 16)?),
        column(rows, 56, 8),
    ]))
}

fn map(
    reader: &mut Reader<'_>,
    field: &[u8],
    inner: Collection,
    values: fn(&[&[u8]]) -> Option<ReductionNode>,
) -> Option<ReductionNode> {
    let owners = Collection::SpotOwners.rows(reader, field)?;
    let count = owners.len();
    let mut outer = BTreeSet::new();
    let mut keys = Stream::new();
    let mut ids = Stream::new();
    let mut lengths = Stream::new();
    let mut rows = Vec::new();
    for (owner, map) in owners {
        if !outer.insert(owner) {
            return None;
        }
        keys.append(owner);
        let entries = inner.rows(reader, map)?;
        lengths.word(entries.len() as u64);
        let mut seen = BTreeSet::new();
        for (id, value) in entries {
            if !seen.insert(id) {
                return None;
            }
            ids.append(id);
            rows.push(value);
        }
    }
    // Empty inner maps still visit their length, including an empty
    // final owner after populated entries from a previous one.
    let inner = if rows.is_empty() {
        None
    } else {
        Some(values(&rows)?)
    };
    let maps = lengths
        .finish()
        .map(|counts| group([ids.finish(), inner, Some(counts)]));
    Some(group([keys.finish(), maps, Some(word_leaf(count as u64))]))
}

pub(super) fn rows(image: &[u8], inputs: &BTreeMap<u64, &[u8]>) -> Option<ReductionRow> {
    let mut reader = Reader::new(inputs);
    let field = &image[0x3ce8..0x3d40];
    let queue = vector(&mut reader, &field[..24])?;
    let first = map(&mut reader, &field[24..56], Collection::SpotFirst, seven)?;
    let second = map(&mut reader, &field[56..], Collection::SpotSecond, four)?;
    Some(ReductionRow {
        index: 18,
        value: group([Some(queue), Some(first), Some(second)]),
    })
}
