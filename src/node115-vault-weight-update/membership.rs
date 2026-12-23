//! Packed ledger membership writes shared by #115 credit and debit.
use super::{MembershipSite, Movement};
use std::collections::BTreeMap;

fn count(node: &[u8]) -> usize {
    u16::from_le_bytes(node[0xe6..0xe8].try_into().unwrap()) as usize
}

fn insert_key(node: &mut [u8], slot: usize, key: &[u8; 20]) {
    let n = count(node);
    let start = 8 + slot * 20;
    node.copy_within(start..8 + 20 * n, start + 20);
    node[start..start + 20].copy_from_slice(key);
    node[0xe6..0xe8].copy_from_slice(&((n + 1) as u16).to_le_bytes());
}

impl Movement {
    /// Apply only the membership phase of an occupied balance movement.
    /// Requires a valid sorted tree and fresh, disjoint allocation addresses
    /// in order, backed by buffers in nodes. Returns false for a duplicate.
    /// None leaves storage unchanged (missing storage or full parent).
    pub fn insert_membership(
        self,
        ledger: &mut [u8],
        nodes: &mut BTreeMap<u64, Vec<u8>>,
        spare: &[u64],
    ) -> Option<bool> {
        let site = self.membership_site(ledger, |p| nodes.get(&p).map(Vec::as_slice))?;
        let len = u64::from_le_bytes(ledger.get(0x138..0x140)?.try_into().ok()?);
        let (Self::Credit(key, _) | Self::Debit(key, _)) = self;
        let (leaf, slot) = match site {
            MembershipSite::Present => return Some(false),
            MembershipSite::Empty => {
                let addr = *spare.first().filter(|&&p| p != 0)?;
                let node = nodes.get_mut(&addr)?.get_mut(..0xe8)?;
                node[..8].fill(0);
                node[0xe6..].fill(0);
                ledger[0x128..0x130].copy_from_slice(&addr.to_le_bytes());
                ledger[0x130..0x138].fill(0);
                (addr, 0)
            }
            MembershipSite::Vacant { leaf, slot } => (leaf, slot),
        };
        let node = nodes.get_mut(&leaf)?;
        if count(node) == 11 {
            split_leaf(ledger, nodes, spare, leaf, slot, &key)?;
        } else {
            insert_key(node, slot, &key);
        }
        ledger[0x138..0x140].copy_from_slice(&len.wrapping_add(1).to_le_bytes());
        Some(true)
    }
}

fn pointer(node: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(node[offset..offset + 8].try_into().unwrap())
}

fn attach(node: &mut [u8], parent: u64, index: usize) {
    node[..8].copy_from_slice(&parent.to_le_bytes());
    node[0xe4..0xe6].copy_from_slice(&(index as u16).to_le_bytes());
}

// #115 0x35064d3. Promote an old key, never the incoming one. Leave
// unused storage in the left leaf intact beyond the new active keys.
fn split_leaf(
    ledger: &mut [u8],
    nodes: &mut BTreeMap<u64, Vec<u8>>,
    spare: &[u64],
    leaf: u64,
    slot: usize,
    key: &[u8; 20],
) -> Option<()> {
    let left = &nodes[&leaf];
    let right = *spare.first()?;
    if right == 0 || right == leaf || nodes.get(&right)?.len() < 232 {
        return None;
    }
    let parent = pointer(left, 0);
    // Validate all buffers before modifying either leaf.
    let (branch, index, old_count) = if parent == 0 {
        let root = *spare.get(1)?;
        if root == 0 || root == right || root == leaf || nodes.get(&root)?.len() < 328 {
            return None;
        }
        (root, 0, 0)
    } else {
        let branch = nodes.get(&parent)?.get(..328)?;
        let n = count(branch);
        let i = u16::from_le_bytes(left[0xe4..0xe6].try_into().unwrap()) as usize;
        if n >= 11 || i > n || parent == right {
            return None;
        }
        for j in i + 1..=n {
            let child = pointer(branch, 0xe8 + 8 * j);
            if child == right || nodes.get(&child)?.len() < 232 {
                return None;
            }
        }
        (parent, i, n)
    };

    let pivot = match slot {
        0..=4 => 4,
        5 | 6 => 5,
        _ => 6,
    };
    let at = 8 + pivot * 20;
    let separator: [u8; 20] = left[at..at + 20].try_into().unwrap();
    let mut suffix = [0; 120];
    let bytes = 0xe4 - at - 20;
    suffix[..bytes].copy_from_slice(&left[at + 20..0xe4]);
    let sibling = nodes.get_mut(&right).unwrap();
    sibling[8..8 + bytes].copy_from_slice(&suffix[..bytes]);
    sibling[0xe6..0xe8].copy_from_slice(&((10 - pivot) as u16).to_le_bytes());
    if slot > pivot {
        insert_key(sibling, slot - pivot - 1, key);
    }
    let left = nodes.get_mut(&leaf).unwrap();
    left[0xe6..0xe8].copy_from_slice(&(pivot as u16).to_le_bytes());
    if slot <= pivot {
        insert_key(left, slot, key);
    }
    if parent == 0 {
        attach(left, branch, 0);
        ledger[0x128..0x130].copy_from_slice(&branch.to_le_bytes());
        ledger[0x130..0x138].copy_from_slice(&1u64.to_le_bytes());
    }
    let owner = nodes.get_mut(&branch).unwrap();
    if parent == 0 {
        owner[..8].fill(0);
        owner[0xe6..0xe8].fill(0);
        owner[0xe8..0xf0].copy_from_slice(&leaf.to_le_bytes());
    }
    insert_key(owner, index, &separator);
    let edge = 0xf0 + index * 8;
    owner.copy_within(edge..0xf0 + old_count * 8, edge + 8);
    owner[edge..edge + 8].copy_from_slice(&right.to_le_bytes());
    for j in index + 1..=old_count + 1 {
        let child = pointer(&nodes[&branch], 0xe8 + 8 * j);
        attach(nodes.get_mut(&child).unwrap(), branch, j);
    }
    Some(())
}
