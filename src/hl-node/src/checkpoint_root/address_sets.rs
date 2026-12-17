//! RE-009-i11359 compact Address sets, ELF VAs 0x5330f90 and 0x5330b20.
//! The descriptor contains a root ID, tree height and total member count.
use node115_abci::abci_hash::{Blake3Hasher, ReductionNode, ReductionRow, blake3_hash};
use std::collections::{BTreeMap, BTreeSet};

fn word(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(at..at + 8)?.try_into().ok()?))
}

struct Members<'a> {
    nodes: &'a BTreeMap<u64, &'a [u8]>,
    visited: BTreeSet<u64>,
    addresses: BTreeSet<[u8; 20]>,
    count: usize,
    digest: Blake3Hasher,
}

impl Members<'_> {
    fn visit(&mut self, id: u64, height: u64, parent: u64, edge: usize) -> Option<()> {
        if id == 0 || !self.visited.insert(id) {
            return None;
        }
        let bytes = *self.nodes.get(&id)?;
        let half = |offset| {
            Some(u16::from_le_bytes(bytes.get(offset..offset + 2)?.try_into().ok()?) as usize)
        };
        let len = half(0xe6)?;
        if !(1..=11).contains(&len)
            || word(bytes, 0)? != parent
            || (parent != 0 && half(0xe4)? != edge)
        {
            return None;
        }
        // Equivalent to left descent, ascending for the separator, then
        // descending its right edge. Never sort the visited member bytes.
        for i in 0..=len {
            if height > 0 {
                self.visit(word(bytes, 0xe8 + i * 8)?, height - 1, id, i)?;
            }
            if i < len {
                let start = 8 + i * 20;
                let key: [u8; 20] = bytes.get(start..start + 20)?.try_into().ok()?;
                if self.addresses.len() == self.count || !self.addresses.insert(key) {
                    return None;
                }
                self.digest.update(&key);
            }
        }
        Some(())
    }
}

fn subtree(field: &[u8], nodes: &BTreeMap<u64, &[u8]>) -> Option<ReductionNode> {
    let count = usize::try_from(word(field, 16)?).ok()?;
    let mut children = Vec::with_capacity(2);
    if count != 0 {
        let height = word(field, 8)?;
        // Every accepted internal node has at least two children, and
        // every accepted leaf has at least one member. Bound recursion
        // without allocating anything from the supplied count.
        if height > u64::from(count.ilog2()) || count > nodes.len().saturating_mul(11) {
            return None;
        }
        let mut members = Members {
            nodes,
            visited: BTreeSet::new(),
            addresses: BTreeSet::new(),
            count,
            digest: Blake3Hasher::new(),
        };
        members.visit(word(field, 0)?, height, 0, 0)?;
        if members.addresses.len() != count {
            return None;
        }
        children.push(ReductionRow {
            index: 0,
            value: ReductionNode::Leaf(members.digest.finalize()),
        });
    }
    children.push(ReductionRow {
        index: 1,
        value: ReductionNode::Leaf(blake3_hash(&field[16..24])),
    });
    Some(ReductionNode::Nested(children))
}

pub(super) fn rows<'a>(
    image: &'a [u8],
    nodes: &'a BTreeMap<u64, &'a [u8]>,
) -> impl Iterator<Item = ReductionRow> + 'a {
    [(7, 0x41e8), (44, 0x4250)]
        .into_iter()
        .filter_map(move |(index, offset)| {
            Some(ReductionRow {
                index,
                value: subtree(&image[offset..offset + 24], nodes)?,
            })
        })
}
