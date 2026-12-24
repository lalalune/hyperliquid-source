//! #115 0x3c1ec40 (429 B): saturating total of the first value word over the
//! two-representation token-volume ledger at user +0xa0. The only caller
//! found statically is 0x2f107ff, through GOT slot 0x64e8bb8, which compares
//! the result with 999_999. The ledger layout repeats the inlined loops of
//! referral_volume.rs (0x3c17390) and stake_delta.rs (0x3c154d0). This file
//! is self-contained so that the packet compiles it alone; the type names are
//! projections, not recovered names.
use std::collections::{BTreeMap, VecDeque, btree_map, vec_deque};

/// Projection of the 48-byte value. Only the first word is read.
#[repr(C)]
#[derive(Default, Clone, Copy)]
pub struct TokenVolume {
    pub cumulative: u64,
    other_words: [u64; 5],
}

impl TokenVolume {
    pub fn new(cumulative: u64) -> Self {
        Self {
            cumulative,
            ..Self::default()
        }
    }
}

/// The deque arm owns the niche: a capacity word of i64::MIN selects the tree.
pub enum TokenVolumes {
    Deque(VecDeque<(u64, TokenVolume)>),
    Tree(BTreeMap<u64, TokenVolume>),
}

enum Entries<'a> {
    Deque(vec_deque::Iter<'a, (u64, TokenVolume)>),
    Tree(btree_map::Iter<'a, u64, TokenVolume>),
}

/// Wrapper iterator; it reproduces the tree tag transfer (setne sil,
/// mov cl,sil) noted in the referral-volume packet.
pub struct Rows<'a>(Entries<'a>);
impl<'a> Iterator for Rows<'a> {
    type Item = (&'a u64, &'a TokenVolume);
    fn next(&mut self) -> Option<Self::Item> {
        self.0.next()
    }
}

/// Stand-in for the direct call to the shared tree iterator 0x37c6220. That
/// callee lives in another codegen unit, so its caller cannot assume the
/// iterator pointer stays private. black_box models that: without it LLVM
/// clones a deque-only loop (589 B instead of 429 B).
#[inline(never)]
fn tree_next<'a>(
    rows: &mut btree_map::Iter<'a, u64, TokenVolume>,
) -> Option<(&'a u64, &'a TokenVolume)> {
    std::hint::black_box(&mut *rows).next()
}

impl<'a> Iterator for Entries<'a> {
    type Item = (&'a u64, &'a TokenVolume);
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Deque(d) => d.next().map(|(key, value)| (key, value)),
            Self::Tree(t) => tree_next(t),
        }
    }
}

impl TokenVolumes {
    fn entries(&self) -> Rows<'_> {
        Rows(match self {
            Self::Deque(d) => Entries::Deque(d.iter()),
            Self::Tree(t) => Entries::Tree(t.iter()),
        })
    }
}

/// Stand-in for the returning overflow hook reached through GOT 0x64e4ea8
/// (kind 0, location l1/src/qtys/impl_ntl.rs:682:1 at 0x646e990).
#[cold]
#[inline(never)]
#[track_caller]
pub fn report_overflow(kind: u8) {
    std::hint::black_box((kind, std::panic::Location::caller()));
}

/// Only the ledger at +0xa0 is read.
#[repr(C)]
pub struct VolumeUser {
    before: [u64; 20],
    pub volumes: TokenVolumes,
}

impl Default for VolumeUser {
    fn default() -> Self {
        Self::new(TokenVolumes::Deque(VecDeque::new()))
    }
}
impl VolumeUser {
    pub fn new(volumes: TokenVolumes) -> Self {
        Self {
            before: [0; 20],
            volumes,
        }
    }

    /// 0x3c1ec40. On carry the hook runs and the sum saturates at u64::MAX.
    #[inline(always)]
    pub fn total_volume(&self) -> u64 {
        let mut total = 0u64;
        for (_, value) in self.volumes.entries() {
            total = match total.checked_add(value.cumulative) {
                Some(sum) => sum,
                None => {
                    report_overflow(0);
                    total.saturating_add(value.cumulative)
                }
            };
        }
        total
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    fn both(rows: &[(u64, u64)]) -> [VolumeUser; 2] {
        let rows: Vec<_> = rows
            .iter()
            .map(|&(k, v)| (k, TokenVolume::new(v)))
            .collect();
        [
            VolumeUser::new(TokenVolumes::Deque(rows.iter().copied().collect())),
            VolumeUser::new(TokenVolumes::Tree(rows.iter().copied().collect())),
        ]
    }

    #[test]
    fn layout() {
        assert_eq!(offset_of!(VolumeUser, volumes), 0xa0);
        assert_eq!(size_of::<TokenVolume>(), 48);
        assert_eq!(size_of::<(u64, TokenVolume)>(), 56);
        assert_eq!(size_of::<Rows<'_>>(), 72);
    }

    #[test]
    fn sums_and_saturates_in_both_representations() {
        for user in both(&[]) {
            assert_eq!(user.total_volume(), 0);
        }
        for user in both(&[(1, 400_000), (2, 599_999)]) {
            assert_eq!(user.total_volume(), 999_999);
        }
        for user in both(&[(1, u64::MAX), (2, 1), (3, 5)]) {
            assert_eq!(user.total_volume(), u64::MAX);
        }
    }

    #[test]
    fn wrapped_deque_visits_both_slices() {
        let mut rows = VecDeque::with_capacity(4);
        for k in 0..4 {
            rows.push_back((k, TokenVolume::new(10)));
        }
        rows.pop_front();
        rows.pop_front();
        rows.push_back((7, TokenVolume::new(3)));
        rows.push_back((8, TokenVolume::new(4)));
        assert_eq!(rows.as_slices().1.len(), 2);
        assert_eq!(
            VolumeUser::new(TokenVolumes::Deque(rows)).total_volume(),
            27
        );
    }
}
