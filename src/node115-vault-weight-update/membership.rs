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
    /// None leaves storage unchanged (missing storage or split required).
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
            return None;
        }
        insert_key(node, slot, &key);
        ledger[0x138..0x140].copy_from_slice(&len.wrapping_add(1).to_le_bytes());
        Some(true)
    }
}
