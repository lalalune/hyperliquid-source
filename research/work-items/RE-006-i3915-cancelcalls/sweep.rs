// MIT. Adapted from RE-006-i3915-book-user-cancel and RE-006-i3915-cancel-selector.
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
pub enum WaitMap {
    Small(VecDeque<(u64, Row)>),
    Tree(BTreeMap<u64, Row>),
}
// Only the 224-byte pair stride and key position are relevant here.
// The shape of the rest of a secondary entry is a hypothesis.
pub struct Row(pub BTreeMap<u64, Vec<u64>>, pub [u64; 24]);
pub struct State(pub BTreeSet<usize>, pub VecDeque<u64>, pub WaitMap);

#[repr(C)]
pub struct Slot {
    pub tag: u32,
    pub pad: [u8; 188],
    pub skip: bool,
    pub gap: [u8; 47],
    pub id: u64,
    pub tail: [u8; 24],
}
use std::collections::{btree_map, vec_deque, BTreeSet};
enum Secondary<'a> {
    Tree(btree_map::Iter<'a, u64, Row>),
    Small(vec_deque::Iter<'a, (u64, Row)>),
}
impl<'a> Iterator for Secondary<'a> {
    type Item = &'a u64;
    fn next(&mut self) -> Option<&'a u64> {
        match self {
            Self::Tree(i) => i.next().map(|(k, _)| k),
            Self::Small(i) => i.next().map(|(k, _)| k),
        }
    }
}

// With this declaration order rustc 1.95.0 initializes the secondary
// iterator first, but places the primary iterator at offset zero.
struct Both<A, B> {
    second: Option<B>,
    first: Option<A>,
}
impl<T, A: Iterator<Item = T>, B: Iterator<Item = T>> Iterator for Both<A, B> {
    type Item = T;
    fn next(&mut self) -> Option<T> {
        if let Some(a) = &mut self.first {
            if let Some(v) = a.next() {
                return Some(v);
            }
            self.first = None;
        }
        self.second.as_mut()?.next()
    }
}
#[inline(always)]
fn select(s: &State, slab: &Vec<Slot>, all: bool) -> BTreeMap<u64, ()> {
    if all {
        let a =
            s.0.iter()
                .filter_map(|&i| slab.get(i).filter(|r| r.tag != 2).map(|r| (r.id, ())));
        Both {
            second: Some(
                match &s.2 {
                    WaitMap::Tree(t) => Secondary::Tree(t.iter()),
                    WaitMap::Small(d) => Secondary::Small(d.iter()),
                }
                .map(|k| (*k, ())),
            ),
            first: Some(a),
        }
        .collect()
    } else {
        s.0.iter()
            .filter_map(|&i| {
                slab.get(i)
                    .filter(|r| r.tag != 2 && !r.skip)
                    .map(|r| (r.id, ()))
            })
            .collect()
    }
}

type User = [u8; 20];

pub enum Map {
    Small(VecDeque<(User, State)>),
    Tree(BTreeMap<User, State>),
}
#[repr(C)]
pub struct Book {
    prefix: [u64; 16],
    slots: Vec<Slot>,
    padding: [u64; 10],
    users: Map,
    tail: [u64; 3],
}

#[inline(always)]
fn find(d: &VecDeque<(User, State)>, u: &User) -> Result<usize, usize> {
    d.binary_search_by(|(k, _)| k.cmp(u))
}

use std::mem::ManuallyDrop;
#[repr(transparent)]
pub struct Removed(ManuallyDrop<State>);
impl Drop for Removed {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { ManuallyDrop::drop(&mut self.0) }
    }
}
type Journal = Vec<u64>;
#[cfg(not(test))]
extern "Rust" {
    fn user_remove(map: &mut Map, u: &User) -> Option<Removed>;
    fn unlink_id(b: &mut Book, oid: u64, user: User, ex: &u64, j: &mut Journal, r: u8);
}
#[inline(never)]
pub fn remove(map: &mut Map, u: &User) -> Option<Removed> {
    unsafe { user_remove(map, u) }
}
#[inline(never)]
pub fn unlink(b: &mut Book, oid: u64, user: User, ex: &u64, j: &mut Journal, r: u8) {
    unsafe { unlink_id(b, oid, user, ex, j, r) }
}
#[no_mangle]
pub fn cancel(book: &mut Book, user: User, all: bool, ex: &u64, j: &mut Journal, r: u8) {
    let v = match &book.users {
        Map::Small(d) => find(d, &user).ok().and_then(|i| d.get(i)).map(|(_, v)| v),
        Map::Tree(m) => m.get(&user),
    };
    if let Some(v) = v {
        for (oid, _) in select(v, &book.slots, all) {
            unlink(book, oid, user, ex, j, r);
        }
        if all {
            remove(&mut book.users, &user);
        }
    }
}

#[cfg(test)]
unsafe fn user_remove(map: &mut Map, u: &User) -> Option<Removed> {
    let value = match map {
        Map::Small(d) => find(d, u).ok().and_then(|i| d.remove(i)).map(|(_, v)| v),
        Map::Tree(t) => t.remove(u),
    };
    value.map(|v| Removed(ManuallyDrop::new(v)))
}
#[cfg(test)]
unsafe fn unlink_id(b: &mut Book, oid: u64, user: User, ex: &u64, j: &mut Journal, r: u8) {
    assert_eq!((user, *ex, r), ([7; 20], 42, 14));
    match &b.users {
        Map::Small(d) => assert!(find(d, &user).is_ok()),
        Map::Tree(t) => assert!(t.contains_key(&user)),
    }
    j.push(oid);
    // The selected IDs must remain valid after a callback changes the book.
    b.slots.clear();
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};
    #[test]
    fn layout() {
        assert_eq!(size_of::<State>(), 88);
        assert_eq!(size_of::<Option<Removed>>(), 88);
        assert_eq!(offset_of!(State, 0), 64);
        assert_eq!(offset_of!(State, 2), 32);
        assert_eq!(size_of::<(User, State)>(), 112);
        assert_eq!(offset_of!((User, State), 1), 24);
        assert_eq!(size_of::<(u64, Row)>(), 224);
        assert_eq!(size_of::<Slot>(), 272);
        assert_eq!(offset_of!(Slot, skip), 192);
        assert_eq!(offset_of!(Slot, id), 240);
        assert_eq!(offset_of!(Book, slots), 128);
        assert_eq!(offset_of!(Book, users), 232);
    }
    fn fixture(tree: bool, secondary: bool) -> Book {
        let row = |id| (id, Row(BTreeMap::new(), [0; 24]));
        let mut d = VecDeque::with_capacity(3);
        d.extend([row(0), row(1), row(7)]);
        d.pop_front();
        d.push_back(row(u64::MAX));
        assert!(!d.as_slices().1.is_empty());
        let waiting = if secondary {
            WaitMap::Tree(d.into_iter().collect())
        } else {
            WaitMap::Small(d)
        };
        let value = State(
            BTreeSet::from([0, 1, 2, 3, 4, usize::MAX]),
            VecDeque::new(),
            waiting,
        );
        let empty = || {
            State(
                BTreeSet::new(),
                VecDeque::new(),
                WaitMap::Tree(BTreeMap::new()),
            )
        };
        let mut users = VecDeque::with_capacity(3);
        users.extend([([1; 20], empty()), ([2; 20], empty()), ([4; 20], empty())]);
        users.pop_front();
        users.push_back(([7; 20], value));
        assert!(!users.as_slices().1.is_empty());
        let users = if tree {
            Map::Tree(users.into_iter().collect())
        } else {
            Map::Small(users)
        };
        let row = |tag, skip, id| Slot {
            tag,
            skip,
            id,
            pad: [0; 188],
            gap: [0; 47],
            tail: [0; 24],
        };
        let slots = vec![
            row(0, true, 3),
            row(2, false, 5),
            row(1, false, 9),
            row(0, false, 7),
        ];
        Book {
            prefix: [0; 16],
            padding: [0; 10],
            tail: [0; 3],
            slots,
            users,
        }
    }
    #[test]
    fn both_modes_capture_ids_before_removal() {
        for tree in [false, true] {
            for secondary in [false, true] {
                for all in [false, true] {
                    let mut book = fixture(tree, secondary);
                    let mut journal = Vec::new();
                    cancel(&mut book, [9; 20], all, &42, &mut journal, 14);
                    assert!(journal.is_empty() && book.slots.len() == 4);
                    cancel(&mut book, [7; 20], all, &42, &mut journal, 14);
                    let count = match &book.users {
                        Map::Small(d) => d.len(),
                        Map::Tree(t) => t.len(),
                    };
                    assert_eq!(count, if all { 2 } else { 3 });
                    let mut expected = if all {
                        vec![1, 3, 7, 9, u64::MAX]
                    } else {
                        vec![7, 9]
                    };
                    assert_eq!(journal, expected);
                    book.slots = fixture(tree, secondary).slots;
                    cancel(&mut book, [7; 20], all, &42, &mut journal, 14);
                    if !all {
                        expected.extend([7, 9]);
                    }
                    assert_eq!(journal, expected);
                }
            }
        }
    }
    #[test]
    fn empty_selection_still_removes_user_when_requested() {
        let mut book = fixture(true, true);
        let mut journal = Vec::new();
        cancel(&mut book, [4; 20], true, &42, &mut journal, 14);
        assert!(journal.is_empty());
        assert!(matches!(book.users,Map::Tree(ref t) if !t.contains_key(&[4;20])));
    }
}
