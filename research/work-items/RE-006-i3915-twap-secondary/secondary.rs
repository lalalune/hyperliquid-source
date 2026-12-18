//! RE-006. TWAP secondary-first removal for node #115.
#[cfg(not(test))]
mod allocator {
    use std::alloc::{GlobalAlloc, Layout};
    unsafe extern "C" {
        fn _rjem_malloc(size: usize) -> *mut u8;
        fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
        fn _rjem_sdallocx(p: *mut u8, size: usize, flags: i32);
    }
    struct Jem;
    #[global_allocator]
    static ALLOC: Jem = Jem;
    // Same alignment policy as RE-006-node115-orderbook-fde-rebuild.
    fn flags(l: Layout) -> i32 {
        if l.align() <= 16 && l.align() <= l.size() {
            0
        } else {
            l.align().trailing_zeros() as i32
        }
    }
    // SAFETY: static archive only. Requires the matching prefixed jemalloc
    // ABI at final link. Tests use the platform allocator instead.
    unsafe impl GlobalAlloc for Jem {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            if flags(layout) == 0 {
                unsafe { _rjem_malloc(layout.size()) }
            } else {
                unsafe { _rjem_mallocx(layout.size(), flags(layout)) }
            }
        }
        unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
            unsafe {
                _rjem_sdallocx(p, layout.size(), flags(layout));
            }
        }
    }
}
#[allow(dead_code)]
mod mymap;
use mymap::{Entry, L1Map};
type User = [u8; 20];
#[repr(C)]
pub struct Alt(u64, bool, [u8; 79]);
type Orders = L1Map<u64, Alt>;
#[repr(C)]
pub struct Tracker([u64; 3], L1Map<User, L1Map<u64, Live>>, L1Map<User, Orders>);
#[inline(never)]
fn secondary(t: &mut Tracker, u: User, k: u64) -> Option<Alt> {
    if let Entry::Occupied(mut account) = t.2.entry(u) {
        let value = account.get_mut().remove(&k);
        if account.get().is_empty() {
            let (_, orders) = account.remove_entry();
            drop(orders);
        }
        value
    } else {
        None
    }
}

#[repr(C)]
pub struct Live([u64; 4], [u8; 2], bool, [u8; 69]);
#[repr(u64)]
pub enum Record {
    Alt(Alt),
    Live(Live),
}
// Only Missing is constructed. The other variants model size and alignment.
#[repr(u16)]
pub enum Failure {
    Missing = 0xd4,
    Other([u128; 6]),
    Message(String),
}

pub type Take = Result<Record, Failure>;
#[unsafe(no_mangle)]
pub fn take(t: &mut Tracker, u: User, k: u64) -> Take {
    if let Some(a) = secondary(t, u, k) {
        return Take::Ok(Record::Alt(a));
    }
    let m = t.1.get_mut(&u);
    if let Some(m) = m {
        let Some(order) = m.remove(&k) else {
            return Err(Failure::Missing);
        };
        if m.is_empty() {
            t.1.remove(&u);
        }
        return Take::Ok(Record::Live(order));
    }
    Take::Err(Failure::Missing)
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, VecDeque};
    fn map<K: Ord, V, const N: usize>(tree: bool, a: [(K, V); N]) -> L1Map<K, V> {
        if tree {
            L1Map::Large(BTreeMap::from(a))
        } else {
            L1Map::Small(VecDeque::from(a))
        }
    }
    fn row(x: u64) -> Alt {
        Alt(x, true, [0; 79])
    }
    const U: User = [9; 20];
    #[test]
    fn full_take() {
        for tree in [true, false] {
            let mut t = Tracker(
                [0; 3],
                map(
                    tree,
                    [(U, map(tree, [(4, Live([21; 4], [0; 2], false, [0; 69]))]))],
                ),
                map(tree, [(U, map(tree, [(4, row(31))]))]),
            );
            assert!(matches!(take(&mut t, U, 4), Ok(Record::Alt(Alt(31, ..)))));
            assert!(t.2.is_empty());
            assert!(!t.1.is_empty());
            assert!(matches!(take(&mut t,U,4),Ok(Record::Live(x)) if x.0[0]==21));
            assert!(t.1.is_empty());
            assert!(matches!(take(&mut t, U, 4), Err(Failure::Missing)));
        }
    }

    #[test]
    fn abi() {
        assert_eq!(std::mem::offset_of!(Tracker, 2), 0x38);
        assert_eq!(size_of::<(User, Orders)>(), 56);
        assert_eq!(size_of::<(u64, Alt)>(), 96);
        assert_eq!(size_of::<Option<Alt>>(), 88);
        assert_eq!(std::mem::offset_of!(Alt, 1), 8);
    }
    #[test]
    fn prune_even_on_miss() {
        for big in [true, false] {
            let mut t = Tracker([0; 3], map(false, []), map(big, [(U, map(false, []))]));
            assert!(secondary(&mut t, U, 7).is_none());
            assert!(t.2.is_empty());
        }
    }
    #[test]
    fn retain_neighbors() {
        for big in [true, false] {
            let mut t = Tracker(
                [0; 3],
                map(false, []),
                map(false, [(U, map(big, [(0, row(5)), (u64::MAX, row(7))]))]),
            );
            assert!(secondary(&mut t, [0; 20], 0).is_none());
            assert!(secondary(&mut t, U, 42).is_none());
            assert_eq!(secondary(&mut t, U, u64::MAX).unwrap().0, 7);
            assert!(secondary(&mut t, U, u64::MAX).is_none());
            assert_eq!(secondary(&mut t, U, 0).unwrap().0, 5);
            assert!(t.2.is_empty());
        }
    }
    #[test]
    fn tree_prune() {
        let mut t = Tracker(
            [0; 3],
            map(false, []),
            L1Map::Large(
                (0..80)
                    .map(|i| ([i; 20], map(false, [(3, row(i.into()))])))
                    .collect(),
            ),
        );
        for i in (0..80).rev() {
            assert_eq!(secondary(&mut t, [i; 20], 3).unwrap().0, u64::from(i));
            assert_eq!(t.2.len(), i as usize);
        }
    }
}
