//! Safe value model of node #115's validator-epoch ring search.
//!
//! The input slice is the physical ring buffer. This API validates only the
//! supplied live view; its error types and layout are not the native ABI.
#![no_std]
#![forbid(unsafe_code)]

mod membership;
pub use membership::Admission;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Search {
    Found { logical_index: usize },
    Missing { insertion_index: usize },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InvalidView {
    Bounds,
    Order,
}

/// Searches a sorted logical view of a circular buffer for an epoch.
///
/// A wrapped equal key in physical slot zero wins. Otherwise the last
/// equal logical index is returned on a hit. On a miss, the index
/// before which the epoch belongs is returned. This matches the target
/// routine's `al`/`rdx` result semantics: `Found` corresponds to `al = 0`,
/// while `Missing` corresponds to `al = 1`; both carry the logical index.
///
/// `head` must name a physical slot when storage is nonempty, even when
/// `live == 0`. The live elements must be sorted in logical order. Empty
/// storage accepts only `head == 0`.
pub fn search(
    physical: &[u64],
    head: usize,
    live: usize,
    target: u64,
) -> Result<Search, InvalidView> {
    let capacity = physical.len();
    if live > capacity || (capacity == 0 && head != 0) || (capacity != 0 && head >= capacity) {
        return Err(InvalidView::Bounds);
    }

    let logical = |index: usize| {
        let tail = capacity - head;
        if index < tail {
            physical[head + index]
        } else {
            physical[index - tail]
        }
    };

    for index in 1..live {
        if logical(index - 1) > logical(index) {
            return Err(InvalidView::Order);
        }
    }

    Ok(search_sorted(logical, capacity - head, live, target))
}

fn search_sorted(logical: impl Fn(usize) -> u64, split: usize, live: usize, target: u64) -> Search {
    // The wrapped pivot has a dedicated equality return at 0x4551852.
    if live > split && logical(split) == target {
        return Search::Found {
            logical_index: split,
        };
    }

    // Outside that shortcut, equality retains the higher probe in both spans.
    let mut low = 0;
    let mut high = live;
    while low < high {
        let middle = low + (high - low) / 2;
        if logical(middle) <= target {
            low = middle + 1;
        } else {
            high = middle;
        }
    }

    if low > 0 && logical(low - 1) == target {
        Search::Found {
            logical_index: low - 1,
        }
    } else {
        Search::Missing {
            insertion_index: low,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum EpochLookup<'a> {
    Missing,
    Selected { epoch: u64, members: &'a [u8; 48] },
}

fn word(bytes: &[u8], start: usize) -> u64 {
    u64::from_le_bytes(bytes[start..start + 8].try_into().unwrap())
}

/// Select the descriptor consumed by staking_projection::project_members.
/// The native map must be sorted and have consistent height and links.
/// Missing storage or an unsupported extent produces a local Bounds error.
/// A successful selection still requires traversal before returning success.
pub fn lookup_epoch<'a>(
    map: &[u8; 32],
    epoch: u64,
    resolve: impl Fn(u64) -> Option<&'a [u8]>,
) -> Result<EpochLookup<'a>, InvalidView> {
    let bounds = InvalidView::Bounds;
    let storage = |ptr| {
        if ptr == 0 {
            Err(bounds)
        } else {
            resolve(ptr).ok_or(bounds)
        }
    };
    let capacity = word(map, 0);
    let mut address = word(map, 8);
    let selected = |bytes: &'a [u8]| {
        Ok(EpochLookup::Selected {
            epoch,
            members: bytes.try_into().map_err(|_| bounds)?,
        })
    };
    if capacity == 1 << 63 {
        if address == 0 {
            return Ok(EpochLookup::Missing);
        }
        let mut height = word(map, 16);
        if height > 64 {
            return Err(bounds);
        }
        loop {
            let node = storage(address)?;
            let len = u16::from_le_bytes(node.get(0x272..0x274).ok_or(bounds)?.try_into().unwrap())
                as usize;
            if len > 11 {
                return Err(bounds);
            }
            let mut slot = 0;
            while slot < len {
                let key = word(node, 0x218 + 8 * slot);
                if key == epoch {
                    return selected(&node[48 * slot..48 * (slot + 1)]);
                }
                if key > epoch {
                    break;
                }
                slot += 1;
            }
            if height == 0 {
                return Ok(EpochLookup::Missing);
            }
            height -= 1;
            address = word(
                node.get(..0x280 + 8 * slot).ok_or(bounds)?,
                0x278 + 8 * slot,
            );
        }
    }
    let live = usize::try_from(word(map, 24)).map_err(|_| bounds)?;
    if live == 0 {
        return Ok(EpochLookup::Missing);
    }
    let capacity = usize::try_from(capacity).map_err(|_| bounds)?;
    let raw_head = usize::try_from(word(map, 16)).map_err(|_| bounds)?;
    let head = raw_head.checked_sub(capacity).unwrap_or(raw_head);
    if live > capacity || head >= capacity {
        return Err(bounds);
    }
    let rows = storage(address)?
        .get(..capacity.checked_mul(56).ok_or(bounds)?)
        .ok_or(bounds)?
        .as_chunks::<56>()
        .0;
    let split = capacity - head;
    let row = |i: usize| &rows[if i < split { head + i } else { i - split }];
    match search_sorted(|i| word(row(i), 0), split, live, epoch) {
        Search::Missing { .. } => Ok(EpochLookup::Missing),
        Search::Found { logical_index } => {
            // 0x36c7bed adds the original head and only subtracts capacity once.
            let sum = raw_head.checked_add(logical_index).ok_or(bounds)?;
            let slot = sum.checked_sub(capacity).unwrap_or(sum);
            selected(&rows.get(slot).ok_or(bounds)?[8..])
        }
    }
}

impl<'a> EpochLookup<'a> {
    /// Apply the #115 profile caller's output writes. Pass a closure calling
    /// staking_projection::profile_build::build_in with the selected members.
    /// A miss skips construction. A builder stop leaves output untouched.
    /// For a null root the copied height word comes from prior stack contents.
    /// Supply synthetic bytes for that field, which has no logical value.
    pub fn write_profiles<E>(
        self,
        output: &mut [u8; 40],
        empty_height: [u8; 8],
        build: impl FnOnce(&'a [u8; 48]) -> Result<[u8; 24], E>,
    ) -> Result<(), E> {
        match self {
            Self::Missing => {
                output[..2].copy_from_slice(&155u16.to_le_bytes());
                output[8..16].fill(0);
            }
            Self::Selected { epoch, members } => {
                let mut header = build(members)?;
                if word(&header, 0) == 0 {
                    header[8..16].copy_from_slice(&empty_height);
                }
                output[8..32].copy_from_slice(&header);
                output[32..].copy_from_slice(&epoch.to_le_bytes());
                output[..2].copy_from_slice(&418u16.to_le_bytes());
            }
        }
        Ok(())
    }
}

#[test]
fn profile_miss_skips_builder_and_stop_preserves_output() {
    let mut out = [0xcd; 40];
    EpochLookup::Missing
        .write_profiles::<()>(&mut out, [0; 8], |_| panic!())
        .unwrap();
    assert_eq!(out[..2], [155, 0]);
    assert_eq!(out[2..8], [0xcd; 6]);
    assert_eq!(out[8..16], [0; 8]);
    assert_eq!(out[16..], [0xcd; 24]);
    let before = out;
    let hit = EpochLookup::Selected {
        epoch: 3,
        members: &[0; 48],
    };
    assert_eq!(hit.write_profiles(&mut out, [0; 8], |_| Err(7)), Err(7));
    assert_eq!(out, before);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_singleton_and_linear_boundaries() {
        assert_eq!(
            search(&[], 0, 0, 9),
            Ok(Search::Missing { insertion_index: 0 })
        );
        assert_eq!(
            search(&[10], 0, 1, 10),
            Ok(Search::Found { logical_index: 0 })
        );
        assert_eq!(
            search(&[10], 0, 1, 9),
            Ok(Search::Missing { insertion_index: 0 })
        );
        assert_eq!(
            search(&[10], 0, 1, 11),
            Ok(Search::Missing { insertion_index: 1 })
        );
        assert_eq!(
            search(&[10, 20, 30], 0, 3, 20),
            Ok(Search::Found { logical_index: 1 })
        );
        assert_eq!(
            search(&[10, 20, 30], 0, 3, 15),
            Ok(Search::Missing { insertion_index: 1 })
        );
    }

    #[test]
    fn wrapped_storage_uses_logical_indexes() {
        // Physical slot 3 is logical index 0; the unused slot is not observed.
        let ring = [20, 30, u64::MAX, 10];
        assert_eq!(
            search(&ring, 3, 3, 10),
            Ok(Search::Found { logical_index: 0 })
        );
        assert_eq!(
            search(&ring, 3, 3, 20),
            Ok(Search::Found { logical_index: 1 })
        );
        assert_eq!(
            search(&ring, 3, 3, 30),
            Ok(Search::Found { logical_index: 2 })
        );
        assert_eq!(
            search(&ring, 3, 3, 25),
            Ok(Search::Missing { insertion_index: 2 })
        );
        assert_eq!(
            search(&ring, 3, 3, 31),
            Ok(Search::Missing { insertion_index: 3 })
        );
    }

    #[test]
    fn duplicate_epochs_respect_the_physical_split() {
        let hit = |logical_index| Ok(Search::Found { logical_index });
        assert_eq!(search(&[5, 5, 5], 0, 3, 5), hit(2));
        assert_eq!(search(&[5, 5, 5], 2, 3, 5), hit(1));
        assert_eq!(search(&[5, 8, 8, 4], 3, 4, 8), hit(3));
        assert_eq!(search(&[9, 4, 4, 5], 1, 4, 4), hit(1));
        assert_eq!(search(&[4, 4, 4], 1, 2, 4), hit(1));
    }

    #[test]
    fn validates_view_before_searching() {
        assert_eq!(search(&[], 1, 0, 0), Err(InvalidView::Bounds));
        assert_eq!(search(&[1, 2], 2, 0, 0), Err(InvalidView::Bounds));
        assert_eq!(search(&[1, 2], 0, 3, 0), Err(InvalidView::Bounds));
        assert_eq!(search(&[2, 1], 0, 2, 1), Err(InvalidView::Order));
    }

    #[test]
    fn spare_physical_slots_do_not_enter_the_live_order() {
        let ring = [u64::MAX, u64::MAX, 10, 20];
        assert_eq!(
            search(&ring, 2, 2, 10),
            Ok(Search::Found { logical_index: 0 })
        );
        assert_eq!(
            search(&ring, 2, 2, 20),
            Ok(Search::Found { logical_index: 1 })
        );
    }
}

#[cfg(test)]
mod native_tests {
    use super::*;

    #[test]
    fn normalized_search_does_not_renormalize_a_wrapped_selection() {
        let mut map = [0; 32];
        map.copy_from_slice(&[4u64, 8, 6, 4].map(u64::to_le_bytes).concat());
        let mut data = [0; 224];
        for (row, key) in data.chunks_exact_mut(56).zip([1u64 << 63, u64::MAX, 0, 1]) {
            row[..8].copy_from_slice(&key.to_le_bytes());
        }
        assert_eq!(
            lookup_epoch(&map, u64::MAX, |_| Some(&data)),
            Err(InvalidView::Bounds)
        );
        assert_eq!(
            lookup_epoch(&map, 2, |_| Some(&data)),
            Ok(EpochLookup::Missing)
        );
        assert!(matches!(
            lookup_epoch(&map, 1, |_| Some(&data)),
            Ok(EpochLookup::Selected { epoch: 1, .. })
        ));
    }

    #[test]
    fn missing_branch_storage_is_distinct_from_missing_key() {
        let mut map = [0; 32];
        map.copy_from_slice(&[1u64 << 63, 8, 1, 1].map(u64::to_le_bytes).concat());
        let mut node = [0; 0x274];
        node[0x272] = 1;
        assert_eq!(
            lookup_epoch(&map, 1, |_| Some(&node)),
            Err(InvalidView::Bounds)
        );
        map[16] = 0;
        assert_eq!(
            lookup_epoch(&map, 1, |_| Some(&node)),
            Ok(EpochLookup::Missing)
        );
        node[0x272] = 12;
        assert_eq!(
            lookup_epoch(&map, 1, |_| Some(&node)),
            Err(InvalidView::Bounds)
        );
    }
}
