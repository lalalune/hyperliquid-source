#![forbid(unsafe_code)]
#![allow(dead_code)]

use base_stub::{IntoIter, L1Map};
use std::hint::black_box;
use std::ptr::drop_in_place;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

type Digest = [u8; 32];
type Address = [u8; 20];
// Opaque non-dropping payload. The stride and alignment, not its fields, are inferred.
type Payload = [u64; 9];

#[repr(C)]
struct Votes {
    by_digest: L1Map<Digest, Payload>,
    signatures: L1Map<Address, Payload>,
}

enum Selection {
    Selected(Digest),
    Pending,
}

#[repr(C)]
struct Round {
    candidates: L1Map<Digest, Votes>,
    selection: Selection,
}


// Retain both the split and the consuming iterator used immediately after it.
fn main() {
    black_box(L1Map::<u64, Round>::split_off as *const ());
    black_box(drop_in_place::<IntoIter<u64, Round>> as *const ());
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::mem::{offset_of, size_of};
    use std::rc::Rc;

    #[test]
    fn strides_and_offsets() {
        assert_eq!(size_of::<(Address, Payload)>(), 96);
        assert_eq!(size_of::<(Digest, Payload)>(), 104);
        assert_eq!(size_of::<(Digest, Votes)>(), 96);
        assert_eq!(offset_of!(Votes, signatures), 32);
        assert_eq!(size_of::<Round>(), 72);
        assert_eq!(offset_of!(Round, selection), 32);
        assert_eq!(size_of::<(u64, Round)>(), 80);
        assert_eq!(offset_of!((u64, Round), 1), 8);
        assert_eq!(size_of::<IntoIter<u64, Round>>(), 72);
    }

    fn round(n: u64) -> Round {
        let mut tree = std::collections::BTreeMap::new();
        for j in 0..40 {
            tree.insert(
                [j; 32],
                Votes {
                    by_digest: L1Map::Small(VecDeque::from([([j; 32], [n; 9])])),
                    signatures: L1Map::Large([([j; 20], [n; 9])].into()),
                },
            );
        }
        Round {
            candidates: L1Map::Large(tree),
            selection: Selection::Selected([1; 32]),
        }
    }

    #[test]
    fn split_and_drop_before_and_after_iteration() {
        for (len, cut) in [(0, 0), (16, 7), (80, 31), (80, 32), (80, 48), (80, 80)] {
            for take in [0, 1, cut] {
                let mut map: L1Map<_, _> = if len < 32 {
                    L1Map::Small((0..len).map(|k| (k, round(k))).collect())
                } else {
                    L1Map::Large((0..len).map(|k| (k, round(k))).collect())
                };
                let suffix = map.split_off(&cut);
                assert_eq!(matches!(map, L1Map::Small(_)), cut < 32);
                assert_eq!(matches!(suffix, L1Map::Small(_)), len - cut < 32);
                let mut iter = map.into_iter();
                for k in 0..take.min(cut) {
                    assert_eq!(iter.next().unwrap().0, k);
                }
                assert_eq!(iter.size_hint().0 as u64, cut.saturating_sub(take));
                drop(iter);
                for (k, row) in suffix {
                    assert!(k >= cut);
                    let votes = row.candidates.get(&[1; 32]).unwrap();
                    assert_eq!(votes.signatures.get(&[1; 20]), Some(&[k; 9]));
                }
            }
        }
    }

    #[test]
    fn wrapped_queue_releases_both_slices() {
        // Use observable values to check release semantics independently of the stride.
        let owner = Rc::new(());
        let mut rows = VecDeque::with_capacity(12);
        for k in 0..12u64 {
            rows.push_back((k, owner.clone()));
        }
        for k in 12..18 {
            rows.pop_front();
            rows.push_back((k, owner.clone()));
        }
        assert_eq!(rows.as_slices().1.len(), 6);
        let mut iter = L1Map::Small(rows).into_iter();
        assert_eq!(iter.next().unwrap().0, 6);
        assert_eq!(Rc::strong_count(&owner), 12);
        drop(iter);
        assert_eq!(Rc::strong_count(&owner), 1);
    }
}
