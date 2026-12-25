//! Slot 9. The six-group tracker passes a collection of clocked maps
//! and a single clocked map through the same value visitor (0x3714560).
use super::{
    Stream, group,
    signature_trackers::{Collection, Reader},
    word_leaf,
};
use node115_abci::abci_hash::{ReductionNode, ReductionRow, blake3_hash};
use std::collections::{BTreeMap, BTreeSet};

fn word(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}

// The 32-byte set nodes place the parent *after* the eleven slots.
// The caller may append several sets into one shared output stream.
struct Members<'a, 's, F> {
    nodes: &'a BTreeMap<u64, &'a [u8]>,
    seen: &'s mut BTreeSet<u64>,
    keys: BTreeSet<[u8; 32]>,
    remaining: usize,
    append: F,
}

impl<F: FnMut(&[u8; 32])> Members<'_, '_, F> {
    fn visit(&mut self, id: u64, height: u64, parent: u64, edge: u16) -> Option<()> {
        if id == 0 || !self.seen.insert(id) {
            return None;
        }
        let b = *self.nodes.get(&id)?;
        b.get(..0x170)?;
        let n = u16::from_le_bytes(b[0x16a..0x16c].try_into().ok()?);
        if !(1..=11).contains(&n)
            || word(b, 0x160) != parent
            || (parent != 0 && b[0x168..0x16a] != edge.to_le_bytes())
        {
            return None;
        }
        self.remaining = self.remaining.checked_sub(n as usize)?;
        if height > 0 {
            b.get(..0x170 + (n as usize + 1) * 8)?;
        }
        for i in 0..=n {
            let j = i as usize;
            if height > 0 {
                self.visit(word(b, 0x170 + j * 8), height - 1, id, i)?;
            }
            if i < n {
                let key: [u8; 32] = b[32 * j..32 * (j + 1)].try_into().ok()?;
                if !self.keys.insert(key) {
                    return None;
                }
                (self.append)(&key);
            }
        }
        Some(())
    }
}

pub(super) fn visit_set(
    field: &[u8],
    nodes: &BTreeMap<u64, &[u8]>,
    seen: &mut BTreeSet<u64>,
    append: impl FnMut(&[u8; 32]),
) -> Option<()> {
    let count = usize::try_from(word(field, 16)).ok()?;
    if count == 0 {
        return Some(());
    }
    let height = word(field, 8);
    if count > nodes.len().saturating_mul(11) || height > u64::from(count.ilog2()) {
        return None;
    }
    let mut walk = Members {
        nodes,
        seen,
        keys: BTreeSet::new(),
        remaining: count,
        append,
    };
    walk.visit(word(field, 0), height, 0, 0)?;
    (walk.remaining == 0).then_some(())
}

fn address_maps(reader: &mut Reader<'_>, entries: &[&[u8]]) -> Option<ReductionNode> {
    let mut keys = Stream::new();
    let mut words = Stream::new();
    let mut counts = Stream::new();
    let mut first = Stream::new();
    let mut second = Stream::new();
    for b in entries {
        let rows = Collection::StakeMembers.rows(reader, &b[..32])?;
        counts.word(rows.len() as u64);
        let mut seen = BTreeSet::new();
        for (key, value) in rows {
            if !seen.insert(key) {
                return None;
            }
            keys.append(key);
            words.append(value);
        }
        first.append(&b[32..52]);
        second.append(&b[52..72]);
    }
    let inner = group([keys.finish(), words.finish(), counts.finish()]);
    Some(group([Some(inner), first.finish(), second.finish()]))
}

fn clocked(reader: &mut Reader<'_>, fields: &[&[u8]]) -> Option<ReductionNode> {
    let mut keys = Stream::new();
    let mut counts = Stream::new();
    let mut clocks = Stream::new();
    let mut entries = Vec::new();
    for b in fields {
        let rows = Collection::StakeValidators.rows(reader, &b[..32])?;
        counts.word(rows.len() as u64);
        let mut seen = BTreeSet::new();
        for (key, value) in rows {
            if !seen.insert(key) {
                return None;
            }
            keys.append(key);
            entries.push(value);
        }
        clocks.time(&b[32..44]);
    }
    let values = if entries.is_empty() {
        None
    } else {
        Some(address_maps(reader, &entries)?)
    };
    let map = group([keys.finish(), values, counts.finish()]);
    Some(group([Some(map), clocks.finish()]))
}

pub(super) fn rows(image: &[u8], inputs: &BTreeMap<u64, &[u8]>) -> Option<ReductionRow> {
    let b = &image[0x3f08..0x3f88];
    let mut reader = Reader::new(inputs);
    let mut keys = Stream::new();
    let mut fields = Vec::new();
    let mut seen = BTreeSet::new();
    for (key, value) in Collection::StakeHistory.rows(&mut reader, &b[..32])? {
        if !seen.insert(key) {
            return None;
        }
        keys.append(key);
        fields.push(value);
    }
    let clocks = if fields.is_empty() {
        None
    } else {
        Some(clocked(&mut reader, &fields)?)
    };
    let outer = group([keys.finish(), clocks, Some(word_leaf(fields.len() as u64))]);
    let one = clocked(&mut reader, &[&b[32..80]])?;
    let mut members = Stream::new();
    visit_set(&b[104..128], inputs, &mut BTreeSet::new(), |key| {
        members.append(key)
    })?;
    let set = group([members.finish(), Some(word_leaf(word(b, 120)))]);
    Some(ReductionRow {
        index: 9,
        value: group([
            Some(outer),
            Some(word_leaf(word(b, 88))),
            Some(one),
            Some(word_leaf(word(b, 96))),
            Some(ReductionNode::Leaf(blake3_hash(&b[80..88]))),
            Some(set),
        ]),
    })
}
