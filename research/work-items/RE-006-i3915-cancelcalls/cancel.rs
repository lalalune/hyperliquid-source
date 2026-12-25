// MIT. Lower #115 orderbook recursion, borrowing or copying the user.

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
// #115 recursive cancellation. Port the dimensions from RE-006-node115-orderbook-p03-lifecycle.
use std::collections::{BTreeMap, VecDeque};
type User = [u8; 20];
#[repr(C)]
pub struct Terms {
    first: Option<usize>,
    links: [u64; 4],
    children: Vec<u64>,
    tail: [u64; 14],
}
#[repr(C)]
pub struct Resting {
    prev: Option<usize>,
    next: Option<usize>,
    terms: Terms,
    fields: [u64; 4],
    user: User,
    flag: bool,
}
pub enum Entry {
    Occupied(Resting),
    Vacant(usize),
}
#[repr(C)]
pub struct Trigger(Terms, [u64; 4]);
#[repr(C)]
pub struct Child(Terms, [u64; 3]);
pub enum Waiting {
    Trigger(Trigger),
    Child(Child),
}
pub enum Map<K, V> {
    Small(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}
#[repr(C)]
pub struct State([u64; 4], Map<u64, Waiting>, [u64; 3]);
use indexmap::IndexMap;
use std::hash::{BuildHasherDefault, Hasher};

#[derive(Default)]
struct IdHash(u64);
impl Hasher for IdHash {
    fn write(&mut self, data: &[u8]) {
        self.write_u64(u64::from_ne_bytes(data.try_into().unwrap()));
    }
    fn write_u64(&mut self, key: u64) {
        self.0 = key.wrapping_mul(0xf1357aea2e62a9c5);
    }
    fn finish(&self) -> u64 {
        self.0.rotate_left(20)
    }
}

// The hash builder is exercised only with the IndexMap u64 key type.
type Ids = IndexMap<u64, usize, BuildHasherDefault<IdHash>>;
#[repr(C)]
pub struct Book {
    ids: Ids,
    pad: [u64; 9],
    slab: Vec<Entry>,
    pad2: [u64; 10],
    users: Map<User, State>,
    tail: [u64; 3],
}
pub type Exchange = [u64; 8];
pub type Events = Vec<u64>;
#[repr(u8)]
pub enum Failure {
    Missing,
    Other,
}
#[cfg(not(test))]
extern "Rust" {
    fn remove_resting(
        b: &mut Book,
        id: u64,
        user: &User,
        ex: &Exchange,
        journal: &mut Events,
        why: u8,
    );
    fn remove_copy(b: &mut Book, id: u64, user: User, ex: &Exchange, journal: &mut Events, why: u8);
}
#[inline(never)]
pub fn unlink_ref(
    b: &mut Book,
    id: u64,
    user: &User,
    ex: &Exchange,
    journal: &mut Events,
    why: u8,
) {
    unsafe { remove_resting(b, id, user, ex, journal, why) }
}
#[inline(never)]
pub fn unlink_value(
    b: &mut Book,
    id: u64,
    user: User,
    ex: &Exchange,
    journal: &mut Events,
    why: u8,
) {
    unsafe { remove_copy(b, id, user, ex, journal, why) }
}
#[inline(never)]
fn compare_user(a: &User, b: &User) -> std::cmp::Ordering {
    a.cmp(b)
}
#[inline(never)]
pub fn binary_user(d: &VecDeque<(User, State)>, k: &User) -> Result<usize, usize> {
    d.binary_search_by(|(j, _)| compare_user(j, k))
}
impl Map<User, State> {
    #[inline(always)]
    fn get(&self, k: &User) -> Option<&State> {
        match self {
            Self::Small(d) => binary_user(d, k)
                .ok()
                .and_then(|i| d.get(i))
                .map(|(_, v)| v),
            Self::Tree(t) => t.get_key_value(k).map(|(_, v)| v),
        }
    }
}
#[inline(never)]
#[no_mangle]
pub fn binary_wait(d: &VecDeque<(u64, Waiting)>, k: &u64) -> Result<usize, usize> {
    let (a, b) = d.as_slices();
    if b.first().is_some_and(|(j, _)| j <= k) {
        b.binary_search_by_key(k, |(x, _)| *x)
            .map(|i| i.wrapping_add(a.len()))
            .map_err(|i| i.wrapping_add(a.len()))
    } else {
        a.binary_search_by_key(k, |(x, _)| *x)
    }
}
impl Map<u64, Waiting> {
    #[inline(always)]
    fn get(&self, k: &u64) -> Option<&Waiting> {
        match self {
            Self::Small(d) => binary_wait(d, k)
                .ok()
                .and_then(|i| d.get(i))
                .map(|(_, v)| v),
            Self::Tree(t) => t.get_key_value(k).map(|(_, v)| v),
        }
    }
}
impl Book {
    #[inline(always)]
    fn find(&self, user: User, oid: u64) -> Option<&Terms> {
        match self.ids.get(&oid) {
            Some(&i) => match self.slab.get(i)? {
                Entry::Occupied(o) if o.user == user => Some(&o.terms),
                _ => None,
            },
            None => Some(match self.users.get(&user)?.1.get(&oid)? {
                Waiting::Trigger(t) => &t.0,
                Waiting::Child(t) => &t.0,
            }),
        }
    }
    #[inline(never)]
    #[no_mangle]
    pub fn cancel_ref(
        &mut self,
        user: &User,
        oid: u64,
        ex: &Exchange,
        events: &mut Events,
        why: u8,
    ) -> Result<(), Failure> {
        let Some(t) = self.find(*user, oid) else {
            return Err(Failure::Missing);
        };

        // SAFETY: Vec<u64> allocations cannot exceed isize::MAX bytes.
        unsafe { std::hint::assert_unchecked(t.children.len() <= isize::MAX as usize / 8) };
        for c in Vec::<u64>::from(t.children.as_slice()) {
            let _ = self.cancel_ref(user, c, ex, events, why);
        }
        unlink_ref(self, oid, user, ex, events, why);
        Ok(())
    }
    #[inline(never)]
    #[no_mangle]
    pub fn cancel_val(
        &mut self,
        user: User,
        oid: u64,
        ex: &Exchange,
        events: &mut Events,
        why: u8,
    ) -> Result<(), Failure> {
        let Some(t) = self.find(user, oid) else {
            return Err(Failure::Missing);
        };

        // SAFETY: Vec<u64> allocations cannot exceed isize::MAX bytes.
        unsafe { std::hint::assert_unchecked(t.children.len() <= isize::MAX as usize / 8) };
        for c in Vec::<u64>::from(t.children.as_slice()) {
            let _ = self.cancel_val(user, c, ex, events, why);
        }
        unlink_value(self, oid, user, ex, events, why);
        Ok(())
    }
}

// Compile one more hasher specialization for the same indexmap core probe,
// as in RE-006-i3915-orderbook-orig-size. Excluded from the comparison.
pub fn contains_order_id(map: &IndexMap<u64, usize>, oid: u64) -> bool {
    map.contains_key(&oid)
}

#[cfg(test)]
use tests::{remove_copy, remove_resting};

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    const WHO: User = [0x44; 20];
    const EX: Exchange = [0x501; 8];
    const ROOT: u64 = 10;
    const ACTIVE: u64 = 11;
    const TRIGGER: u64 = 17;
    const CHILD: u64 = 19;
    const MISSING: u64 = 65535;
    fn terms(ids: &[u64]) -> Terms {
        Terms {
            first: None,
            links: [0; 4],
            children: ids.to_vec(),
            tail: [0; 14],
        }
    }
    fn resting(ids: &[u64]) -> Entry {
        Entry::Occupied(Resting {
            prev: None,
            next: None,
            terms: terms(ids),
            fields: [0; 4],
            user: WHO,
            flag: false,
        })
    }
    fn trigger(ids: &[u64]) -> Waiting {
        Waiting::Trigger(Trigger(terms(ids), [0; 4]))
    }
    fn child(ids: &[u64]) -> Waiting {
        Waiting::Child(Child(terms(ids), [0; 3]))
    }
    fn wrapped<K: Ord, V>(tree: bool, spare: (K, V), mut entries: Vec<(K, V)>) -> Map<K, V> {
        let mut d = VecDeque::with_capacity(entries.len());
        let last = entries.pop().unwrap();
        d.push_back(spare);
        d.extend(entries);
        d.pop_front();
        d.push_back(last);
        assert!(!d.as_slices().1.is_empty());
        if tree {
            Map::Tree(d.into_iter().collect())
        } else {
            Map::Small(d)
        }
    }
    fn fixture(a: bool, b: bool) -> Book {
        let mut ids = Ids::default();
        ids.insert(ROOT, 0);
        ids.insert(ACTIVE, 1);
        let waiting = wrapped(
            b,
            (0, child(&[])),
            vec![
                (TRIGGER, trigger(&[ACTIVE, MISSING])),
                (CHILD, child(&[])),
                (u64::MAX, child(&[CHILD])),
            ],
        );
        let empty = || State([0; 4], Map::Tree(BTreeMap::new()), [0; 3]);
        let users = wrapped(
            a,
            ([0; 20], empty()),
            vec![
                ([2; 20], empty()),
                ([3; 20], empty()),
                (WHO, State([0; 4], waiting, [0; 3])),
            ],
        );
        Book {
            ids,
            pad: [0; 9],
            slab: vec![
                resting(&[TRIGGER, MISSING, u64::MAX, TRIGGER]),
                resting(&[]),
            ],
            pad2: [0; 10],
            users,
            tail: [0; 3],
        }
    }

    // Test-only observation at the unlinked helper boundary. Changing
    // the original list during the first child tests that the caller took
    // an owned snapshot. The callback intentionally leaves all IDs visible
    // so a repeated child must be visited twice.
    pub(super) unsafe fn remove_resting(
        b: &mut Book,
        id: u64,
        user: &User,
        ex: &Exchange,
        journal: &mut Events,
        why: u8,
    ) {
        assert_eq!((*user, *ex, why), (WHO, EX, 11));
        assert!(b.find(*user, id).is_some());
        journal.push(id);
        if let Entry::Occupied(root) = &mut b.slab[0] {
            root.terms.children.clear()
        }
    }
    pub(super) unsafe fn remove_copy(
        b: &mut Book,
        id: u64,
        user: User,
        ex: &Exchange,
        journal: &mut Events,
        why: u8,
    ) {
        assert_eq!(why, 14);
        remove_resting(b, id, &user, ex, journal, 11)
    }
    fn run(b: &mut Book, copied: bool, who: User, id: u64) -> (bool, Events) {
        let mut events = vec![];
        let result = if copied {
            b.cancel_val(who, id, &EX, &mut events, 14)
        } else {
            b.cancel_ref(&who, id, &EX, &mut events, 11)
        };
        (result.is_ok(), events)
    }

    #[test]
    fn layout() {
        assert_eq!(offset_of!(Book, slab), 0x80);
        assert_eq!(offset_of!(Book, users), 0xe8);
        assert_eq!(size_of::<Entry>(), 0x110);
        assert_eq!(offset_of!(Resting, terms), 0x20);
        assert_eq!(offset_of!(Resting, user), 0xf8);
        assert_eq!(offset_of!(Terms, children), 0x30);
        assert_eq!(size_of::<State>(), 0x58);
        assert_eq!(offset_of!(State, 1), 0x20);
        assert_eq!(size_of::<(User, State)>(), 0x70);
        assert_eq!(offset_of!((User, State), 1), 0x18);
        assert_eq!(size_of::<Waiting>(), 0xd8);
        assert_eq!(size_of::<(u64, Waiting)>(), 0xe0);
        assert_eq!(offset_of!((u64, Waiting), 1), 8);
        for (row, offset) in [(trigger(&[]), 0), (child(&[]), 8)] {
            let ptr = match &row {
                Waiting::Trigger(t) => &t.0,
                Waiting::Child(c) => &c.0,
            };
            assert_eq!(
                std::ptr::from_ref(ptr) as usize - std::ptr::from_ref(&row) as usize,
                offset
            );
        }
    }
    #[test]
    fn cloned_children_in_postorder_ignore_failed_recursion() {
        for a in [true, false] {
            for b in [true, false] {
                for copied in [true, false] {
                    let mut book = fixture(a, b);
                    assert_eq!(
                        run(&mut book, copied, WHO, ROOT),
                        (
                            true,
                            vec![ACTIVE, TRIGGER, CHILD, u64::MAX, ACTIVE, TRIGGER, ROOT]
                        )
                    );
                    assert_eq!(run(&mut book, copied, WHO, ROOT), (true, vec![ROOT]));
                }
            }
        }
    }
    #[test]
    fn miss_only_falls_back_when_index_has_no_key() {
        for copied in [true, false] {
            let mut b = fixture(false, false);
            assert_eq!(run(&mut b, copied, WHO, MISSING), (false, vec![]));
            let mut other = WHO;
            other[19] ^= 1;
            assert_eq!(run(&mut b, copied, other, ROOT), (false, vec![]));
            assert_eq!(run(&mut b, copied, other, CHILD), (false, vec![]));
            b.ids.clear();
            assert_eq!(run(&mut b, copied, WHO, CHILD), (true, vec![CHILD]));
            b.ids.insert(ACTIVE, 1);
            assert_eq!(run(&mut b, copied, WHO, ACTIVE), (true, vec![ACTIVE]));
            assert_eq!(run(&mut b, copied, WHO, CHILD), (true, vec![CHILD]));
            b.ids.clear();
            b.ids.insert(CHILD, usize::MAX);
            assert_eq!(run(&mut b, copied, WHO, CHILD), (false, vec![]));
            b.ids.insert(CHILD, 1);
            b.slab[1] = Entry::Vacant(0);
            assert_eq!(run(&mut b, copied, WHO, CHILD), (false, vec![]));
            b.slab[1] = resting(&[]);
            if let Entry::Occupied(o) = &mut b.slab[1] {
                o.user = other;
            }
            assert_eq!(run(&mut b, copied, WHO, CHILD), (false, vec![]));
        }
    }
}
