//! Physical update after admission, for a key already present in a support map.
//! Treat the entire copied slot as opaque, including any padding.
use crate::Voter;

pub type SupportSlot = [u8; 72];

impl Voter {
    fn key(&self) -> &[u8] {
        match self {
            Self::Key20(k) => k,
            Self::Key32(k) => k,
        }
    }
}

fn exchange(bytes: &mut [u8], offset: usize, incoming: SupportSlot) -> Option<SupportSlot> {
    let slot = bytes.get_mut(offset..)?.first_chunk_mut::<72>()?;
    Some(std::mem::replace(slot, incoming))
}

/// Replace a flat lookup hit at logical rank, returning the displaced bytes.
/// Pass the full physical allocation, including unused rows. The caller supplies
/// the selected family's ring after any demotion. A stale hit, wrong key or
/// inconsistent geometry returns None without writing. Native bounds failures
/// can instead enter diagnostics. This does not perform vacant insertion.
pub fn replace_flat_hit(
    allocation: &mut [u8],
    head: usize,
    len: usize,
    rank: usize,
    voter: Voter,
    incoming: SupportSlot,
) -> Option<SupportSlot> {
    let value = match voter {
        Voter::Key20(_) => 24,
        Voter::Key32(_) => 32,
    };
    let stride = value + incoming.len();
    let capacity = allocation.len() / stride;
    if !allocation.len().is_multiple_of(stride) || head >= capacity || len > capacity || rank >= len
    {
        return None;
    }
    // Valid ranks cross the physical end at most once.
    let index = head + rank;
    let physical = if index >= capacity {
        index - capacity
    } else {
        index
    };
    let row = &mut allocation[physical * stride..][..stride];
    if !row.starts_with(voter.key()) {
        return None;
    }
    exchange(row, value, incoming)
}

/// Search a retained tree and replace the first exact hit, including one
/// in an internal node. The map resolves synthetic addresses to node images.
/// Height is the number of edges to a leaf. Supply a valid ordered tree after
/// representation selection. Missing keys and unreadable path fields return
/// None without mutation. No insertion, allocation or rebalancing is modeled.
pub fn replace_tree_hit(
    nodes: &mut std::collections::BTreeMap<u64, Vec<u8>>,
    mut address: u64,
    mut height: usize,
    voter: Voter,
    incoming: SupportSlot,
) -> Option<SupportSlot> {
    use std::cmp::Ordering;
    if height >= nodes.len() {
        return None;
    }
    let (keys, values, count_offset, edges) = match voter {
        Voter::Key20(_) => (0x320, 8, 0x3fe, 0x400),
        Voter::Key32(_) => (0, 0x168, 0x482, 0x488),
    };
    let key = voter.key();
    loop {
        if address == 0 {
            return None;
        }
        let node = nodes.get_mut(&address)?;
        let count = u16::from_le_bytes(*node.get(count_offset..)?.first_chunk()?) as usize;
        if count > 11 {
            return None;
        }
        let mut rank = 0;
        while rank < count {
            let start = keys + rank * key.len();
            match key.cmp(node.get(start..start + key.len())?) {
                Ordering::Less => break,
                Ordering::Equal => return exchange(node, values + rank * incoming.len(), incoming),
                Ordering::Greater => rank += 1,
            }
        }
        height = height.checked_sub(1)?;
        address = u64::from_le_bytes(*node.get(edges + 8 * rank..)?.first_chunk()?);
    }
}

/// Eight-byte alignment places the support payload at +24 or +32.
/// The gap after a short key is padding and is never compared.
#[repr(C, align(8))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Payload(pub SupportSlot);

#[repr(C)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlatRow<K> {
    pub key: K,
    pub value: Payload,
}

/// Search the sorted 96-byte ring. Err carries the logical insertion rank.
#[inline(never)]
pub fn locate20(
    rows: &std::collections::VecDeque<FlatRow<crate::Key20>>,
    key: &crate::Key20,
) -> Result<usize, usize> {
    rows.binary_search_by(|row| row.key.cmp(key))
}

/// Search the sorted 104-byte ring. Err carries the logical insertion rank.
#[inline(never)]
pub fn locate32(
    rows: &std::collections::VecDeque<FlatRow<crate::Key32>>,
    key: &crate::Key32,
) -> Result<usize, usize> {
    rows.binary_search_by(|row| row.key.cmp(key))
}

/// Logical per-family support storage after admission. Flat rows must be
/// strictly sorted by key. A tree can shrink between updates, so its current
/// length alone does not identify the representation used on the last vote.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SupportMap<K> {
    Flat(std::collections::VecDeque<FlatRow<K>>),
    Tree(std::collections::BTreeMap<K, Payload>),
}

impl<K: Ord> SupportMap<K> {
    fn update(
        &mut self,
        key: K,
        incoming: Payload,
        locate: impl FnOnce(&std::collections::VecDeque<FlatRow<K>>, &K) -> Result<usize, usize>,
    ) -> Option<Payload> {
        if let Self::Tree(tree) = self {
            if tree.len() >= 32 {
                return tree.insert(key, incoming);
            }
            // Demotion precedes lookup, even when replacing an existing vote.
            *self = Self::Flat(
                std::mem::take(tree)
                    .into_iter()
                    .map(|(key, value)| FlatRow { key, value })
                    .collect(),
            );
        }
        let Self::Flat(rows) = self else {
            unreachable!()
        };
        match locate(rows, &key) {
            Ok(i) => Some(std::mem::replace(&mut rows[i].value, incoming)),
            Err(i) if rows.len() < 64 => {
                rows.insert(
                    i,
                    FlatRow {
                        key,
                        value: incoming,
                    },
                );
                None
            }
            Err(_) => {
                let mut tree: std::collections::BTreeMap<_, _> =
                    rows.drain(..).map(|row| (row.key, row.value)).collect();
                let old = tree.insert(key, incoming);
                *self = Self::Tree(tree);
                old
            }
        }
    }
}

impl SupportMap<crate::Key20> {
    /// Return the prior support payload, or None on a new vote.
    pub fn insert(&mut self, key: crate::Key20, incoming: Payload) -> Option<Payload> {
        self.update(key, incoming, locate20)
    }
}

impl SupportMap<crate::Key32> {
    /// Return the prior support payload, or None on a new vote.
    pub fn insert(&mut self, key: crate::Key32, incoming: Payload) -> Option<Payload> {
        self.update(key, incoming, locate32)
    }
}
