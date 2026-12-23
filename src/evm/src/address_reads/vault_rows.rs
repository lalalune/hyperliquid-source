//! Physical payload selection in the 0x0802 callback, node #115.
use super::vault_index::{vault_index, VaultEntry};
use std::collections::{BTreeMap, VecDeque};

pub type VaultPayload = [u8; 184];

/// The caller supplies the variant selected by the native first word.
/// Tree pointers are opaque identifiers in a borrowed offline snapshot.
pub enum VaultRows<'a> {
    /// First word 1 << 63. Root and height come from +8 and +16.
    Tree {
        root: u64,
        height: u64,
        nodes: &'a BTreeMap<u64, &'a [u8]>,
    },
    /// All other first words are deque capacities.
    Deque(&'a VecDeque<VaultEntry>),
}

/// Invalid offline snapshot, distinct from a native lookup miss.
#[derive(Debug, PartialEq, Eq)]
pub struct InvalidVaultNode(pub u64);

impl<'a> VaultRows<'a> {
    /// Both helper calls borrow the same payload. Only visited nodes are needed.
    pub fn lookup(&self, key: &[u8; 20]) -> Result<Option<&'a VaultPayload>, InvalidVaultNode> {
        let (mut id, mut height, nodes) = match *self {
            Self::Deque(rows) => {
                return Ok(vault_index(rows, key)
                    .ok()
                    .and_then(|i| rows.get(i))
                    .and_then(|row| row[24..].first_chunk()));
            }
            Self::Tree {
                root,
                height,
                nodes,
            } => (root, height, nodes),
        };
        if id == 0 {
            return Ok(None);
        }
        // A valid root-to-leaf path never visits more nodes than the snapshot.
        for _ in 0..nodes.len() {
            let invalid = InvalidVaultNode(id);
            let node = *nodes.get(&id).ok_or(invalid)?;
            if id == 0 || node.len() < 0x8d0 {
                return Err(InvalidVaultNode(id));
            }
            let count = u16::from_le_bytes([node[0x8ce], node[0x8cf]]) as usize;
            if count > 11 {
                return Err(InvalidVaultNode(id));
            }
            let mut slot = 0;
            for candidate in node[0x7f0..].chunks_exact(20).take(count) {
                match key.as_slice().cmp(candidate) {
                    std::cmp::Ordering::Equal => {
                        return Ok(node[8 + slot * 184..].first_chunk());
                    }
                    std::cmp::Ordering::Less => break,
                    std::cmp::Ordering::Greater => slot += 1,
                }
            }
            if height == 0 {
                return Ok(None);
            }
            let child = node[0x8d0..]
                .chunks_exact(8)
                .nth(slot)
                .ok_or(InvalidVaultNode(id))?;
            id = u64::from_le_bytes(child.try_into().unwrap());
            height -= 1;
        }
        Err(InvalidVaultNode(id))
    }
}
