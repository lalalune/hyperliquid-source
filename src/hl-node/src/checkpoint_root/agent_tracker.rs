//! Slot 3 (0x3d25960). Each 72-byte collection visits its own dense
//! prefix in storage order, with the logical count stored separately.
use super::{Stream, group, signature_trackers::Reader, staking::visit_set, word_leaf};
use node115_abci::abci_hash::{ReductionNode, ReductionRow};
use std::collections::{BTreeMap, BTreeSet};

fn table<'a>(
    reader: &mut Reader<'a>,
    field: &[u8],
    width: usize,
    key_at: usize,
    values: impl FnOnce(&mut Reader<'a>, &'a [u8]) -> Option<ReductionNode>,
) -> Option<ReductionNode> {
    if field[16..24] != field[48..56] {
        return None;
    }
    let bytes = reader.vector(field, width)?;
    let mut keys = Stream::new();
    let mut seen = BTreeSet::new();
    for b in bytes.chunks_exact(width) {
        let key = &b[key_at..key_at + 20];
        if !seen.insert(key) {
            return None;
        }
        keys.append(key);
    }
    let values = if bytes.is_empty() {
        None
    } else {
        Some(values(reader, bytes)?)
    };
    Some(group([
        keys.finish(),
        values,
        Some(word_leaf((bytes.len() / width) as u64)),
    ]))
}

fn clock_and_address<'a>(pairs: impl Iterator<Item = &'a [u8]>) -> [Option<ReductionNode>; 2] {
    let mut times = Stream::new();
    let mut tags = Stream::new();
    let mut addresses = Stream::new();
    for pair in pairs {
        let present = pair[..4] != [0; 4];
        if present {
            times.time(&pair[..12]);
        }
        tags.word(u64::from(present));
        addresses.append(&pair[12..32]);
    }
    [
        tags.finish().map(|t| group([times.finish(), Some(t)])),
        addresses.finish(),
    ]
}

fn named(reader: &mut Reader<'_>, bytes: &[u8]) -> Option<ReductionNode> {
    let mut counts = Stream::new();
    let mut names = Stream::new();
    let mut pairs = Vec::new();
    for row in bytes.chunks_exact(56) {
        counts.append(&row[16..24]);
        for b in reader.vector(row, 56)?.chunks_exact(56) {
            let name = reader.vector(b, 1)?;
            std::str::from_utf8(name).ok()?;
            names.word(name.len() as u64);
            names.append(name);
            pairs.push(&b[24..]);
        }
    }
    let payload = names.finish().map(|names| {
        let [clocks, addresses] = clock_and_address(pairs.into_iter());
        group([Some(names), clocks, addresses])
    });
    Some(group([payload, counts.finish()]))
}

fn queues(reader: &mut Reader<'_>, bytes: &[u8]) -> Option<ReductionNode> {
    let mut words = Stream::new();
    let mut counts = Stream::new();
    for b in bytes.chunks_exact(64) {
        for word in reader.records(b, 8)? {
            words.append(word);
        }
        counts.append(&b[24..32]);
    }
    Some(group([words.finish(), counts.finish()]))
}

fn sets(inputs: &BTreeMap<u64, &[u8]>, bytes: &[u8]) -> Option<ReductionNode> {
    let mut addresses = Stream::new();
    let mut clocks = Stream::new();
    let mut counts = Stream::new();
    let mut seen = BTreeSet::new();
    for b in bytes.chunks_exact(56) {
        visit_set(&b[8..32], inputs, &mut seen, |member| {
            addresses.append(&member[..20]);
            clocks.time(&member[20..]);
        })?;
        counts.append(&b[24..32]);
    }
    let members = addresses
        .finish()
        .map(|a| group([Some(a), clocks.finish()]));
    Some(group([members, counts.finish()]))
}

pub(super) fn rows(image: &[u8], inputs: &BTreeMap<u64, &[u8]>) -> Option<ReductionRow> {
    let mut r = Reader::new(inputs);
    let mut fields = image[0x3af0..0x3c58].chunks_exact(72);
    let a = table(&mut r, fields.next()?, 64, 40, |_, b| {
        Some(group(clock_and_address(b.chunks_exact(64))))
    })?;
    let b = table(&mut r, fields.next()?, 56, 32, named)?;
    let c = table(&mut r, fields.next()?, 48, 8, |_, b| {
        let mut addresses = Stream::new();
        for row in b.chunks_exact(48) {
            addresses.append(&row[28..48]);
        }
        addresses.finish()
    })?;
    let d = table(&mut r, fields.next()?, 64, 40, queues)?;
    let e = table(&mut r, fields.next()?, 56, 32, |_, b| sets(inputs, b))?;
    Some(ReductionRow {
        index: 3,
        value: group([Some(a), Some(b), Some(c), Some(d), Some(e)]),
    })
}
