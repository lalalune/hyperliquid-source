//! #115 0x36c7f70 via 0x3bcb550. Valid unique ring keys only.
//! Active ring weights and either representation of the first voter set.
//! Requires consistent ordered nodes and unique member keys.
extern crate alloc;
use super::{Selected, TREE};
use crate::{project_descriptor, word};
use alloc::collections::{BTreeMap, BTreeSet};

type Key = [u8; 32];

pub fn ring_quorum<'a>(
    members: &[u8; 48],
    selected: Selected,
    resolve: impl Fn(u64) -> Option<&'a [u8]>,
    compare: impl FnOnce(&BTreeMap<Key, u64>, BTreeSet<Key>) -> bool,
) -> Option<bool> {
    let cap = word(members, 0)?;
    if cap == TREE {
        return None;
    }
    let len = word(members, 24)?;
    if len == 0 {
        return Some(false);
    }
    let head = word(members, 16)?;
    let start = head.checked_sub(cap).unwrap_or(head);
    if start >= cap || len > cap {
        return None;
    }
    let rows = resolve(word(members, 8)?)?
        .get(..(cap as usize).checked_mul(104)?)?
        .as_chunks::<104>()
        .0;
    let (before, after) = rows.split_at(start as usize);
    let mut weights = BTreeMap::new();
    for row in after.iter().chain(before).take(len as usize) {
        let weight = project_descriptor(row[32..].try_into().ok()?, &resolve)?.total;
        if weights.insert(row[..32].try_into().ok()?, weight).is_some() {
            return None;
        }
    }
    let mut keys = BTreeSet::new();
    match selected {
        Selected::Ring(spans) => {
            for (ptr, n) in spans {
                if n != 0 {
                    let bytes = resolve(ptr)?.get(..(n as usize).checked_mul(32)?)?;
                    keys.extend(bytes.as_chunks::<32>().0.iter().copied());
                }
            }
        }
        Selected::Tree {
            root,
            height,
            count,
        } if count != 0 => {
            if root == 0 || height > 63 {
                return None;
            }
            // 0x3dd9f10 uses 0x37c9490 for the first and later keys.
            let descriptor = [TREE, root, height, count].map(u64::to_le_bytes);
            let voters = crate::Layout {
                parent: 0x160,
                values: 0,
                edge: 0x168,
                children: 0x170,
            };
            crate::walk_tree(descriptor.as_flattened(), &resolve, voters, |key: &Key| {
                keys.insert(*key);
                Some(())
            })?;
        }
        Selected::Tree { .. } => {}
    }
    Some(compare(&weights, keys))
}
