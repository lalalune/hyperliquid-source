//! The Exchange msc at +0x3908, distinct from the field of the same
//! name in Locus. The 0x3d25f00 visitor constructs twelve children.
use super::{
    Stream,
    address_sets::append_members,
    group, optional,
    signature_trackers::{Collection, Reader},
    with_unit, word_leaf,
};
use node115_abci::abci_hash::{ReductionNode, ReductionRow, blake3_hash};
use std::collections::{BTreeMap, BTreeSet};

fn word(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}

fn byte(b: u8) -> ReductionNode {
    ReductionNode::Leaf(blake3_hash(&[b]))
}

// The two enum visitors instead hash a nested qword in child zero.
fn tag(b: u8) -> Option<u64> {
    (b <= 1).then_some(u64::from(b))
}

fn first_map(reader: &mut Reader<'_>, field: &[u8]) -> Option<ReductionNode> {
    let mut seen = BTreeSet::new();
    let mut keys = Stream::new();
    let mut words = Stream::new();
    let mut tags = Stream::new();
    for (key, value) in Collection::MscTags.rows(reader, field)? {
        if !seen.insert(key) {
            return None;
        }
        keys.append(key);
        words.append(&value[..8]);
        tags.word(tag(value[8])?);
    }
    let values = words
        .finish()
        .map(|w| group([Some(w), Some(group([tags.finish()]))]));
    Some(group([
        keys.finish(),
        values,
        Some(word_leaf(word(field, 24))),
    ]))
}

fn vectors(reader: &mut Reader<'_>, field: &[u8]) -> Option<ReductionNode> {
    // Fixed array of three vectors. Each vector contributes to a
    // common record stream, even when its own count is zero.
    let mut counts = Stream::new();
    let mut left = Stream::new();
    let mut right = Stream::new();
    for v in field[..72].chunks_exact(24) {
        counts.append(&v[16..24]);
        for b in reader.vector(v, 16)?.chunks_exact(16) {
            left.append(&b[..8]);
            right.append(&b[8..16]);
        }
    }
    let pairs = left
        .finish()
        .map(|l| group([Some(l), with_unit(right.finish())]));
    let sequence = group([pairs, counts.finish()]);
    let array = group([Some(sequence), Some(word_leaf(3))]);
    let kind = group([Some(word_leaf(tag(field[72])?))]);
    Some(group([Some(array), Some(kind)]))
}

fn second_map(reader: &mut Reader<'_>, field: &[u8]) -> Option<ReductionNode> {
    let mut seen = BTreeSet::new();
    let mut keys = Stream::new();
    let mut addresses = Stream::new();
    let mut tags = Stream::new();
    let mut times = Stream::new();
    for (key, value) in Collection::MscOwners.rows(reader, field)? {
        if !seen.insert(key) {
            return None;
        }
        keys.append(key);
        times.time(&value[..12]);
        let marker = tag(value[12])?;
        if marker == 1 {
            addresses.append(&value[13..33]);
        }
        tags.word(marker);
    }
    let values = times.finish().map(|t| {
        let owners = group([addresses.finish(), tags.finish()]);
        group([Some(owners), Some(t)])
    });
    Some(group([
        keys.finish(),
        values,
        Some(word_leaf(word(field, 24))),
    ]))
}

pub(super) fn rows(image: &[u8], inputs: &BTreeMap<u64, &[u8]>) -> Option<ReductionRow> {
    let b = &image[0x3908..0x3a00];
    let mut reader = Reader::new(inputs);
    let first = first_map(&mut reader, &b[96..128])?;
    let array = vectors(&mut reader, &b[16..96])?;
    let float = match u32::from_le_bytes(b[..4].try_into().ok()?) {
        0 => optional(None),
        1 => optional(Some(word_leaf(word(b, 8)))),
        _ => return None,
    };
    let pair = group([Some(word_leaf(word(b, 184))), Some(word_leaf(word(b, 176)))]);
    let setting = match b[168] {
        2 => optional(None),
        flag @ 0..=1 => optional(Some(group([
            Some(word_leaf(word(b, 160))),
            Some(byte(flag)),
        ]))),
        _ => return None,
    };
    let mut clock = Stream::new();
    clock.time(&b[232..244]);
    let mut members = Stream::new();
    append_members(&b[208..232], inputs, &mut BTreeSet::new(), &mut members)?;
    let set = group([members.finish(), Some(word_leaf(word(b, 224)))]);
    let second = second_map(&mut reader, &b[128..160])?;
    Some(ReductionRow {
        index: 58,
        value: group([
            Some(first),
            Some(array),
            Some(float),
            Some(pair),
            Some(byte(b[244])),
            Some(byte(b[245])),
            Some(setting),
            Some(word_leaf(word(b, 200))),
            clock.finish(),
            Some(set),
            Some(second),
            Some(word_leaf(word(b, 192))),
        ]),
    })
}
