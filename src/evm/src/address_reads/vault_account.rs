//! Node #115, account valuation at 0x44a9430. Inputs are the resolved
//! per-address collections and the first signed result from 0x3beb980.
use super::vault_lockup::SnapshotError;
use std::collections::{BTreeMap, VecDeque};

/// Valid, unsigned-key-sorted snapshot. Tree represents the 1<<63 tag.
/// The deque is in logical order, including when its backing slices wrap.
pub enum AccountRows<'a, const N: usize> {
    Deque(&'a VecDeque<[u8; N]>),
    Tree {
        root: u64,
        height: u64,
        nodes: &'a BTreeMap<u64, &'a [u8]>,
    },
}

fn word(data: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(data[offset..offset + 8].try_into().unwrap())
}

impl<'a, const N: usize> AccountRows<'a, N> {
    // Zero is the smallest unsigned key. Only the first key of each
    // visited node can match, and only its left edge can contain zero.
    pub(super) fn zero(
        &self,
        key: usize,
        count: usize,
        edge: usize,
    ) -> Result<Option<&'a [u8]>, SnapshotError> {
        let (mut id, mut height, nodes) = match *self {
            Self::Deque(rows) => {
                return Ok(rows
                    .front()
                    .filter(|r| word(&r[..], 0) == 0)
                    .map(|r| &r[..]))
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
        for _ in 0..nodes.len() {
            let node = *nodes.get(&id).ok_or(SnapshotError::InvalidNode(id))?;
            if id == 0 || node.len() < count + 2 {
                return Err(SnapshotError::InvalidNode(id));
            }
            let len = u16::from_le_bytes([node[count], node[count + 1]]);
            if len > 11 {
                return Err(SnapshotError::InvalidNode(id));
            }
            if len > 0 && word(node, key) == 0 {
                return Ok(Some(node));
            }
            if height == 0 {
                return Ok(None);
            }
            if node.len() < edge + 8 {
                return Err(SnapshotError::InvalidNode(id));
            }
            id = word(node, edge);
            height -= 1;
        }
        Err(SnapshotError::InvalidNode(id))
    }
}

/// Signed valuation for one address in follower_equity. The optional
/// quote invokes the caller's 0x3694920 equivalent only for a hit.
/// Its tuple is the low status byte and the unsigned result word.
pub fn account_amount(
    base: i64,
    balances: &AccountRows<'_, 32>,
    positions: &AccountRows<'_, 40>,
    quote: impl FnOnce() -> (u8, u64),
) -> Result<i64, SnapshotError> {
    with_position(base, balances, positions, |_| {
        let (status, value) = quote();
        Ok(if status & 1 == 0 { value } else { 0 })
    })
}

pub(super) fn with_position(
    base: i64,
    balances: &AccountRows<'_, 32>,
    positions: &AccountRows<'_, 40>,
    contribution: impl FnOnce(&[u8]) -> Result<u64, SnapshotError>,
) -> Result<i64, SnapshotError> {
    let balance = balances.zero(8, 0x16a, 0x170)?.map_or(0, |row| {
        let at = match balances {
            AccountRows::Deque(_) => 8,
            AccountRows::Tree { .. } => 0x60,
        };
        word(row, at)
    });
    let extra = match positions.zero(0x168, 0x1c2, 0x1c8)? {
        Some(row) => contribution(row)?,
        None => 0,
    };
    let units = balance.saturating_add(extra) / 100;
    Ok(base.saturating_add(units as i64))
}
