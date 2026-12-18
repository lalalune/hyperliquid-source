//! RE-006. TWAP secondary-first removal for node #115.
#[cfg(not(test))]
mod allocator {
    use std::alloc::{GlobalAlloc, Layout};
    extern "C" {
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
                _rjem_malloc(layout.size())
            } else {
                _rjem_mallocx(layout.size(), flags(layout))
            }
        }
        unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
            _rjem_sdallocx(p, layout.size(), flags(layout));
        }
    }
}
use std::collections::{BTreeMap, VecDeque};
type User = [u8; 20];
// Boolean niches project the observed absence markers. Other bytes are opaque.
#[repr(C)]
pub struct Alt(u64, bool, [u8; 79]);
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
pub enum Index<K, V> {
    Small(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}
type Orders = Index<u64, Live>;
type Users = Index<User, Orders>;
#[repr(C)]
pub struct Tracker([u64; 3], Users, Index<User, Index<u64, Alt>>);
#[inline(never)]
#[no_mangle]
pub fn secondary(t: &mut Tracker, u: User, k: u64) -> Option<Alt> {
    // Normal-return projection only. No unwind claim for this helper.
    let mut index = std::mem::replace(&mut t.2, Index::Small(VecDeque::new()));
    let result = extract(&mut index, u, k);
    t.2 = index;
    result
}
#[inline(never)]
fn extract(index: &mut Index<User, Index<u64, Alt>>, u: User, k: u64) -> Option<Alt> {
    let orders = match index {
        Index::Tree(m) => m.get_mut(&u),
        Index::Small(d) => d
            .binary_search_by(|(key, _)| key.cmp(&u))
            .ok()
            .and_then(|i| d.get_mut(i))
            .map(|(_, v)| v),
    }?;
    let result = orders.remove(&k);
    if orders.is_empty() {
        index.remove(&u);
    }
    result
}
impl<K: Ord, V> Index<K, V> {
    fn is_empty(&self) -> bool {
        match self {
            Index::Small(d) => d.is_empty(),
            Index::Tree(t) => t.is_empty(),
        }
    }
    #[inline(never)]
    fn remove(&mut self, key: &K) -> Option<V> {
        let result = match self {
            Index::Small(d) => d
                .binary_search_by(|(k, _)| k.cmp(key))
                .ok()
                .and_then(|i| d.remove(i))
                .map(|(_, v)| v),
            Index::Tree(t) => t.remove(key),
        };
        if let Index::Tree(t) = self {
            if t.len() < 32 {
                *self = Index::Small(std::mem::take(t).into_iter().collect());
            }
        }
        result
    }
}
#[no_mangle]
pub fn take(t: &mut Tracker, u: User, k: u64) -> Take {
    if let Some(a) = secondary(t, u, k) {
        return Take::Ok(Record::Alt(a));
    }
    let m = match &mut t.1 {
        Index::Tree(m) => m.get_mut(&u),
        Index::Small(d) => find(d, &u).ok().and_then(|i| d.get_mut(i)).map(|(_, v)| v),
    };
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
#[inline(always)]
fn find(d: &VecDeque<(User, Orders)>, u: &User) -> Result<usize, usize> {
    d.binary_search_by(|(key, _)| key.cmp(u))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    const U: User = [7; 20];
    fn order(n: u64) -> Live {
        Live([n; 4], [0; 2], true, [42; 69])
    }
    fn map<K: Ord, V, const N: usize>(tree: bool, entries: [(K, V); N]) -> Index<K, V> {
        if tree {
            Index::Tree(BTreeMap::from(entries))
        } else {
            Index::Small(VecDeque::from(entries))
        }
    }
    fn blank() -> Tracker {
        Tracker([0; 3], map(false, []), map(false, []))
    }

    #[test]
    fn layout() {
        assert_eq!(offset_of!(Tracker, 1), 0x18);
        assert_eq!(offset_of!(Tracker, 2), 0x38);
        assert_eq!(size_of::<(User, Orders)>(), 0x38);
        assert_eq!(size_of::<(u64, Live)>(), 0x70);
        assert_eq!(size_of::<Option<Live>>(), 0x68);
        assert_eq!(size_of::<Option<Alt>>(), 0x58);
        assert_eq!(offset_of!(Live, 2), 0x22);
        assert_eq!(offset_of!(Alt, 1), 8);
        assert_eq!(size_of::<Take>(), 128);
        assert_eq!(size_of::<Failure>(), 112);
    }
    #[test]
    fn priority_and_pruning() {
        for i in 0..16 {
            let mut t = blank();
            t.1 = map(
                i & 1 != 0,
                [(U, map(i & 2 != 0, [(0, order(11)), (u64::MAX, order(20))]))],
            );
            t.2 = map(
                i & 4 != 0,
                [(U, map(i & 8 != 0, [(0, Alt(13, false, [1; 79]))]))],
            );
            assert!(matches!(take(&mut t, [8; 20], 0), Err(Failure::Missing)));
            assert!(matches!(take(&mut t, U, 0), Ok(Record::Alt(Alt(13, ..)))));
            assert!(t.2.is_empty());
            assert!(matches!(take(&mut t,U,0),Ok(Record::Live(x)) if x.0[0]==11));
            assert!(!t.1.is_empty());
            assert!(matches!(take(&mut t, U, 0), Err(Failure::Missing)));
            assert!(matches!(take(&mut t,U,u64::MAX),Ok(Record::Live(x)) if x.0[0]==20));
            assert!(t.1.is_empty());
        }
    }
    #[test]
    fn empty_miss() {
        let mut t = blank();
        t.1 = map(false, [(U, map(true, []))]);
        t.2 = map(true, [(U, map(false, []))]);
        assert!(matches!(take(&mut t, U, 1), Err(Failure::Missing)));
        assert!(t.2.is_empty());
        assert!(!t.1.is_empty());
    }
    #[test]
    fn wrapped() {
        let mut t = blank();
        let mut d = VecDeque::with_capacity(4);
        let row = |n: u8| ([n; 20], map(false, [(3, order(n.into()))]));
        for i in 0..4 {
            d.push_back(row(i))
        }
        for i in 4..7 {
            d.pop_front();
            d.push_back(row(i))
        }
        assert!(!d.as_slices().1.is_empty());
        t.1 = Index::Small(d);
        for n in [6, 3, 5, 4] {
            assert!(matches!(take(&mut t,[n;20],3),Ok(Record::Live(x)) if x.0[0]==n.into()));
        }
        assert!(t.1.is_empty());
    }
    #[test]
    fn demote_below_32() {
        let mut t = blank();
        t.1 = Index::Tree(
            (0..33)
                .map(|n| ([n; 20], map(false, [(3, order(n.into()))])))
                .collect(),
        );
        for n in [15, 31] {
            assert!(matches!(take(&mut t, [n; 20], 3), Ok(Record::Live(_))));
            assert_eq!(matches!(t.1, Index::Tree(_)), n == 15);
        }
        assert!(matches!(take(&mut t, [32; 20], 3), Ok(Record::Live(_))));
    }
}
