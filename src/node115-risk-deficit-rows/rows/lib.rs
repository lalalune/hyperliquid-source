//! Upstream crate of the node 115 deficit row collector (MIT, independently authored): the
//! foundation L1Map model and the all-accounts deficit scan that collects into it. Built as its
//! own crate so that the collector, Vec::dedup_by, BTreeMap::from_iter and driftsort stay out of
//! line as in node 115 (see research/work-items/RE-007-node115-risk-deficit-rows).
use indexmap::IndexMap;
use rayon::prelude::*;
use state::am::{Deficit, Oracle};
use state::margin_resolver::Store;
use state::margin_user_state::MarginRequirement;
use state::{Account, User};
use std::collections::{BTreeMap, VecDeque};
use std::num::NonZeroU8;

pub struct Params {
    pub req: MarginRequirement,
    pub cap: NonZeroU8,
}

/// The node's small/large ordered map (node 115 foundation `L1Map`; the representation is
/// established by RE-001-i3912-l1map-par-dedup and RE-001-parallel-nested-3c6e0e0): at most 64
/// rows in key order in a ring, more in a BTreeMap. The ring's capacity word is the
/// discriminant; i64::MIN selects the tree.
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

/// Largest row count kept as a ring.
pub const SMALL_MAX: usize = 64;

impl<K: Ord + Send, V: Send> FromParallelIterator<(K, V)> for L1Map<K, V> {
    /// node 115 0x3c6df60 for (User, Vec<Deficit>) rows.
    #[inline(never)]
    fn from_par_iter<I: IntoParallelIterator<Item = (K, V)>>(par_iter: I) -> Self {
        let mut v: Vec<(K, V)> = par_iter.into_par_iter().collect();
        v.sort_by(|a, b| a.0.cmp(&b.0));
        // Equal keys: keep the later row.
        v.dedup_by(|a, b| {
            if a.0 == b.0 {
                std::mem::swap(a, b);
                true
            } else {
                false
            }
        });
        Self::pack(v)
    }
}

impl<K: Ord, V> L1Map<K, V> {
    #[inline]
    fn pack(v: Vec<(K, V)>) -> Self {
        if v.len() > SMALL_MAX {
            L1Map::Large(v.into_iter().collect())
        } else {
            let mut d = VecDeque::from(v);
            d.shrink_to_fit();
            L1Map::Small(d)
        }
    }
}

/// Stand-in for UserState::margin_deficits (node 115 0x3beb390), as in
/// src/node115-risk-deficit-scan. Its own body is not compared.
#[inline(never)]
pub fn deficits(
    account: &Account,
    user: &User,
    req: MarginRequirement,
    cap: NonZeroU8,
    o: &Oracle,
    st: &Store,
) -> Vec<Deficit> {
    account.state.margin_deficits(user, req, cap, o, st)
}

pub fn deficits_all(
    states: &IndexMap<User, Account>,
    p: &Params,
    o: &Oracle,
    st: &Store,
) -> L1Map<User, Vec<Deficit>> {
    let find = |user: &User, account: &Account| deficits(account, user, p.req, p.cap, o, st);
    states.par_iter().filter_map(|(user, account)| {
        let entry = (*user, account);
        let d = find(&entry.0, entry.1);
        if d.is_empty() {
            None
        } else {
            Some((entry.0, d))
        }
    }).collect()
}

#[cfg(test)]
mod tests {
    //! Checks of the collector against what node 115 0x3c6df60 shows: the length is re-read
    //! after dedup (0x3c6dfda) and compared with 64 (`cmp rdx,0x40; jbe` at 0x3c6dfe9), the tree
    //! form stores i64::MIN in the first word (0x3c6e01c), the ring form is {cap, ptr, head 0,
    //! len} (0x3c6e032..0x3c6e045), and the dedup (0x3d9b560) swaps equal neighbours before
    //! dropping, so the later row of a user survives.
    use super::*;

    fn key(n: u8) -> User {
        let mut k = [0u8; 20];
        k[19] = n; // differs only in the last 4-byte compare (0x3d9b5a0)
        k
    }

    fn collect(rows: Vec<(User, Vec<u64>)>) -> L1Map<User, Vec<u64>> {
        rows.into_par_iter().collect()
    }

    fn first_word<T>(m: &T) -> u64 {
        // SAFETY: L1Map is at least 8 bytes; reads the discriminant/capacity word only.
        unsafe { *(m as *const T as *const u64) }
    }

    #[test]
    fn layout_matches_target() {
        assert_eq!(std::mem::size_of::<L1Map<User, Vec<Deficit>>>(), 32);
        assert_eq!(std::mem::size_of::<(User, Vec<Deficit>)>(), 0x30);
        assert_eq!(std::mem::size_of::<Deficit>(), 0x30);
        let large = collect((0..65).map(|i| (key(i), vec![i as u64])).collect());
        assert!(matches!(large, L1Map::Large(_)));
        assert_eq!(first_word(&large), 0x8000_0000_0000_0000);
        let small = collect(vec![(key(1), vec![1])]);
        assert!(matches!(small, L1Map::Small(_)));
        assert_eq!(first_word(&small), 1); // shrunk to fit: capacity 1
    }

    #[test]
    fn sorted_and_last_row_per_user_kept() {
        let m = collect(vec![(key(3), vec![30]), (key(1), vec![10]), (key(3), vec![31]), (key(2), vec![20]), (key(1), vec![11])]);
        let L1Map::Small(d) = m else { panic!("expected ring") };
        let got: Vec<_> = d.into_iter().collect();
        assert_eq!(got, vec![(key(1), vec![11]), (key(2), vec![20]), (key(3), vec![31])]);
    }

    #[test]
    fn threshold_applies_after_dedup() {
        // 64 distinct users: ring.
        assert!(matches!(collect((0..64).map(|i| (key(i), vec![])).collect()), L1Map::Small(_)));
        // 65 distinct users: tree.
        let L1Map::Large(t) = collect((0..65).rev().map(|i| (key(i), vec![i as u64])).collect()) else {
            panic!("expected tree")
        };
        assert_eq!(t.len(), 65);
        assert_eq!(t.keys().next(), Some(&key(0)));
        // 65 rows but only 64 users: ring, the duplicate's later row kept.
        let mut rows: Vec<_> = (0..64).map(|i| (key(i), vec![i as u64])).collect();
        rows.push((key(7), vec![700]));
        let L1Map::Small(d) = collect(rows) else { panic!("expected ring") };
        assert_eq!(d.len(), 64);
        assert_eq!(d[7], (key(7), vec![700]));
    }

    #[test]
    fn large_sort_path_keeps_last_row() {
        // More than 20 rows takes driftsort (GOT 0x64e90a0); stability keeps the later row last.
        let mut rows: Vec<_> = (0..40u8).rev().map(|i| (key(i % 30), vec![i as u64])).collect();
        rows.push((key(5), vec![999]));
        let L1Map::Small(d) = collect(rows) else { panic!("expected ring") };
        assert_eq!(d.len(), 30);
        assert_eq!(d[5], (key(5), vec![999]));
        assert!(d.iter().zip(d.iter().skip(1)).all(|(a, b)| a.0 < b.0));
    }

    #[test]
    fn empty_scan_is_an_empty_ring() {
        let m = collect(Vec::new());
        assert_eq!(first_word(&m), 0);
        assert!(matches!(m, L1Map::Small(d) if d.is_empty()));
    }
}
