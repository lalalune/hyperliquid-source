use crate::WithdrawalInputs;

/// Local position within one sorted collection of 32-byte keys.
#[derive(Debug, PartialEq, Eq)]
pub enum SlotProbe {
    /// Existing auxiliary value displaced by this request.
    Replaced { index: usize, previous: [u8; 72] },
    /// Child edge or insertion position. No allocation or descent performed.
    Vacant(usize),
}

impl WithdrawalInputs {
    /// One non-null tree node on the occupied path of #115 0x3cddd50.
    /// Requires an initialized, sorted snapshot. Reject a non-one tag,
    /// missing header or count exceeding the eleven inline key slots.
    pub fn probe_tree_node(&self, node: &mut [u8]) -> Option<SlotProbe> {
        let count = u16::from_le_bytes(node.get(0x482..0x484)?.try_into().ok()?) as usize;
        if self.tagged[0] != 1 || count > 11 {
            return None;
        }
        let key = &self.tagged[1..];
        for (index, stored) in node[..count * 32].chunks_exact(32).enumerate() {
            match key.cmp(stored) {
                core::cmp::Ordering::Less => return Some(SlotProbe::Vacant(index)),
                core::cmp::Ordering::Greater => continue,
                core::cmp::Ordering::Equal => {
                    // Eight bytes separate the eleven keys from the first value.
                    let start = 0x168 + index * 72;
                    let slot = (&mut node[start..start + 72]).try_into().unwrap();
                    return Some(self.replace_slot(index, slot));
                }
            }
        }
        Some(SlotProbe::Vacant(count))
    }

    fn replace_slot(&self, index: usize, slot: &mut [u8; 72]) -> SlotProbe {
        SlotProbe::Replaced {
            index,
            previous: core::mem::replace(slot, self.auxiliary),
        }
    }
}

extern crate alloc;

impl WithdrawalInputs {
    /// Search the circular form and perform the occupied update only.
    /// Requires unique sorted keys. A miss stops before conversion or insert.
    pub fn probe_ring(
        &self,
        rows: &mut self::alloc::collections::VecDeque<crate::WithdrawalRow>,
    ) -> Option<SlotProbe> {
        if self.tagged[0] != 1 {
            return None;
        }
        let key = self.tagged[1..].try_into().unwrap();
        match crate::withdrawal_position(rows, key) {
            Ok(index) => {
                let words = &mut rows[index].1;
                let mut previous = [0; 72];
                for (i, word) in words.iter_mut().enumerate() {
                    let range = i * 8..i * 8 + 8;
                    previous[range.clone()].copy_from_slice(&word.to_le_bytes());
                    *word = u64::from_le_bytes(self.auxiliary[range].try_into().unwrap());
                }
                Some(SlotProbe::Replaced { index, previous })
            }
            Err(index) => Some(SlotProbe::Vacant(index)),
        }
    }
}

/// Outcome of the ring portion of the withdrawal update at #115 0x3cddd50.
#[derive(Debug, PartialEq, Eq)]
pub enum RingUpdate {
    Replaced {
        index: usize,
        previous: [u8; 72],
    },
    Inserted(usize),
    /// A miss at length >= 64 requires a change of representation.
    /// The caller still owns the original rows and pending input.
    NeedsConversion,
}

impl WithdrawalInputs {
    /// Update a sorted unique ring. Invalid tags and conversion leave it untouched.
    pub fn update_ring(
        &self,
        rows: &mut self::alloc::collections::VecDeque<crate::WithdrawalRow>,
    ) -> Option<RingUpdate> {
        Some(match self.probe_ring(rows)? {
            SlotProbe::Replaced { index, previous } => RingUpdate::Replaced { index, previous },
            SlotProbe::Vacant(_) if rows.len() >= 64 => RingUpdate::NeedsConversion,
            SlotProbe::Vacant(index) => {
                let key = self.tagged[1..].try_into().unwrap();
                let words = self.auxiliary_words();
                rows.insert(index, (key, words));
                RingUpdate::Inserted(index)
            }
        })
    }
}

/// Model the initialized stores to the hidden return buffer at 0x3cde288.
/// The vacant arm leaves the payload uninitialized in the native ABI.
fn write_previous(out: &mut [u8; 80], previous: Option<&[u8; 72]>) {
    if let Some(value) = previous {
        out[8..].copy_from_slice(value);
    }
    out[..8].copy_from_slice(&u64::from(previous.is_some()).to_le_bytes());
}

impl RingUpdate {
    /// Write a completed update's native result. A pending conversion
    /// has no result yet and leaves the entire buffer alone.
    pub fn write_return(&self, out: &mut [u8; 80]) -> bool {
        let previous = match self {
            Self::Replaced { previous, .. } => Some(previous),
            Self::Inserted(_) => None,
            Self::NeedsConversion => return false,
        };
        write_previous(out, previous);
        true
    }
}

use self::alloc::collections::{BTreeMap, VecDeque};

/// Logical storage at #115 0x3cddd50. Ring keys must be sorted and unique.
/// This enum does not expose the native pointer layout.
#[derive(Debug, PartialEq, Eq)]
pub enum WithdrawalStore {
    Ring(VecDeque<crate::WithdrawalRow>),
    Tree(BTreeMap<[u8; 32], [u64; 9]>),
}

impl WithdrawalInputs {
    fn auxiliary_words(&self) -> [u64; 9] {
        core::array::from_fn(|i| {
            let start = i * 8;
            u64::from_le_bytes(self.auxiliary[start..start + 8].try_into().unwrap())
        })
    }

    /// Apply a tag-one request and write its native return stores.
    /// Reject other tags before any representation change.
    pub fn update_store(&self, store: &mut WithdrawalStore, out: &mut [u8; 80]) -> bool {
        if self.tagged[0] != 1 {
            return false;
        }
        if let WithdrawalStore::Tree(tree) = store {
            if tree.len() < 32 {
                *store = WithdrawalStore::Ring(core::mem::take(tree).into_iter().collect());
            }
        }
        if let WithdrawalStore::Ring(rows) = store {
            if self.update_ring(rows).unwrap().write_return(out) {
                return true;
            }
            *store = WithdrawalStore::Tree(core::mem::take(rows).into_iter().collect());
        }
        let WithdrawalStore::Tree(tree) = store else {
            unreachable!()
        };
        let key = self.tagged[1..].try_into().unwrap();
        let previous = tree.insert(key, self.auxiliary_words()).map(|words| {
            let mut bytes = [0; 72];
            for (chunk, word) in bytes.chunks_exact_mut(8).zip(words) {
                chunk.copy_from_slice(&word.to_le_bytes());
            }
            bytes
        });
        write_previous(out, previous.as_ref());
        true
    }
}
