//! Slot 6. The adjacent 72-byte collections visit dense rows rather
//! than the split map representation used by other Exchange slots.
use super::{Stream, group, signature_trackers::Reader, word_leaf};
use node115_abci::abci_hash::{ReductionNode, ReductionRow};
use std::collections::{BTreeMap, BTreeSet};

fn dense<'a>(reader: &mut Reader<'a>, field: &[u8], stride: usize) -> Option<&'a [u8]> {
    // Both visitors iterate +16 members but stage the +48 qword
    // for the count child. Admit consistent fixture images only.
    if field[16..24] != field[48..56] {
        return None;
    }
    reader.vector(field, stride)
}

fn first(reader: &mut Reader<'_>, field: &[u8]) -> Option<ReductionNode> {
    let buffer = dense(reader, field, 56)?;
    let mut seen = BTreeSet::new();
    let mut keys = Stream::new();
    let mut counts = Stream::new();
    let mut names = Stream::new();
    let mut left = Stream::new();
    let mut right = Stream::new();
    for row in buffer.chunks_exact(56) {
        if !seen.insert(&row[32..52]) {
            return None;
        }
        keys.append(&row[32..52]);
        counts.append(&row[16..24]);
        for entry in reader.vector(row, 64)?.chunks_exact(64) {
            let name = reader.vector(entry, 1)?;
            std::str::from_utf8(name).ok()?;
            names.word(name.len() as u64);
            names.append(name);
            left.append(&entry[24..44]);
            right.append(&entry[44..64]);
        }
    }
    let records = names
        .finish()
        .map(|stream| group([Some(stream), left.finish(), right.finish()]));
    let vectors = counts.finish().map(|n| group([records, Some(n)]));
    Some(group([
        keys.finish(),
        vectors,
        Some(word_leaf((buffer.len() / 56) as u64)),
    ]))
}

fn second(reader: &mut Reader<'_>, field: &[u8]) -> Option<ReductionNode> {
    let buffer = dense(reader, field, 48)?;
    let mut seen = BTreeSet::new();
    let mut keys = Stream::new();
    let mut values = Stream::new();
    for row in buffer.chunks_exact(48) {
        if !seen.insert(&row[8..28]) {
            return None;
        }
        keys.append(&row[8..28]);
        values.append(&row[28..48]);
    }
    Some(group([
        keys.finish(),
        values.finish(),
        Some(word_leaf((buffer.len() / 48) as u64)),
    ]))
}

pub(super) fn rows(image: &[u8], inputs: &BTreeMap<u64, &[u8]>) -> Option<ReductionRow> {
    let mut reader = Reader::new(inputs);
    let a = first(&mut reader, &image[0x3c58..0x3ca0])?;
    let b = second(&mut reader, &image[0x3ca0..0x3ce8])?;
    Some(ReductionRow {
        index: 6,
        value: group([Some(a), Some(b)]),
    })
}
