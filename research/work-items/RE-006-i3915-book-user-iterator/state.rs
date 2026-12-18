//! MIT. Reuse the selection model from RE-006-i3915-cancel-selector.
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
pub enum Map {
    Small(VecDeque<(u64, Row)>),
    Tree(BTreeMap<u64, Row>),
}
// Only the 224-byte pair stride and key position are relevant here.
// The shape of the rest of a secondary entry is a hypothesis.
pub struct Row(pub BTreeMap<u64, Vec<u64>>, pub [u64; 24]);
pub struct State(pub BTreeSet<usize>, pub VecDeque<u64>, pub Map);

#[repr(C)]
pub struct Slot {
    pub tag: u32,
    pub pad: [u8; 188],
    pub skip: bool,
    pub gap: [u8; 47],
    pub id: u64,
    pub tail: [u8; 24],
}
use std::collections::{btree_set, BTreeSet};
type User = [u8; 20];
pub enum Index {
    Small(VecDeque<(User, State)>),
    Tree(BTreeMap<User, State>),
}
#[repr(C)]
pub struct Book {
    prefix: [u64; 16],
    slab: Vec<Slot>,
    opaque: [u64; 10],
    users: Index,
}
pub struct Pending<'a> {
    pub ids: btree_set::IntoIter<u64>,
    pub book: &'a Book,
    pub user: User,
}
#[no_mangle]
pub fn pending<'a>(b: &'a Book, user: User) -> Option<Pending<'a>> {
    lookup::get(b, &user).map(|s| {
        let ids = selected::select(s, &b.slab, false);
        Pending {
            ids: ids.into_iter(),
            book: b,
            user,
        }
    })
}

mod lookup {
    use super::*;
    pub fn get<'a>(b: &'a Book, user: &User) -> Option<&'a State> {
        match &b.users {
            Index::Tree(t) => t.get(user),
            Index::Small(d) => d
                .binary_search_by(|(k, _)| k.cmp(user))
                .ok()
                .and_then(|i| d.get(i))
                .map(|(_, v)| v),
        }
    }
}

mod selected {
    use super::*;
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
    #[inline]
    pub fn select(s: &State, slab: &Vec<Slot>, all: bool) -> BTreeSet<u64> {
        if all {
            let a =
                s.0.iter()
                    .filter_map(|&i| slab.get(i).filter(|r| r.tag != 2).map(|r| r.id));
            Both {
                second: Some(
                    match &s.2 {
                        Map::Tree(t) => Secondary::Tree(t.iter()),
                        Map::Small(d) => Secondary::Small(d.iter()),
                    }
                    .copied(),
                ),
                first: Some(a),
            }
            .collect()
        } else {
            s.0.iter()
                .filter_map(|&i| slab.get(i).filter(|r| r.tag != 2 && !r.skip).map(|r| r.id))
                .collect()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    fn projection() {
        assert_eq!(offset_of!(Book, slab), 0x80);
        assert_eq!(offset_of!(Book, users), 0xe8);
        assert_eq!(size_of::<State>(), 88);
        assert_eq!(offset_of!(State, 0), 64);
        assert_eq!(size_of::<(User, State)>(), 112);
        assert_eq!(offset_of!((User, State), 1), 24);
        assert_eq!(size_of::<Slot>(), 272);
        assert_eq!(offset_of!(Slot, skip), 192);
        assert_eq!(offset_of!(Slot, id), 240);
        assert_eq!(size_of::<Option<Pending>>(), 104);
        assert_eq!(offset_of!(Pending, ids), 0);
        assert_eq!(offset_of!(Pending, book), 72);
        assert_eq!(offset_of!(Pending, user), 80);
    }

    fn entry(k: u8) -> (User, State) {
        let mut key = [0; 20];
        key[19] = k;
        let ids = if k == 21 {
            BTreeSet::from([0, 1, 2, 3, 4, 5, usize::MAX])
        } else {
            BTreeSet::new()
        };
        let second = Map::Small(VecDeque::from([(11, Row(BTreeMap::new(), [0; 24]))]));
        (key, State(ids, VecDeque::new(), second))
    }

    fn slot(id: u64, tag: u32, skip: bool) -> Slot {
        Slot {
            tag,
            pad: [0; 188],
            skip,
            gap: [0; 47],
            id,
            tail: [0; 24],
        }
    }

    fn exercise(users: Index) {
        let book = Book {
            prefix: [0; 16],
            slab: vec![
                slot(u64::MAX, 0, false),
                slot(3, 2, false),
                slot(9, 1, true),
                slot(0, 1, false),
                slot(0, 1, false),
            ],
            opaque: [0; 10],
            users,
        };
        for k in [0, 1, 20, 21, 22, 255] {
            let key = entry(k).0;
            let p = pending(&book, key);
            // The first word is initialized on all three branches in this build.
            let tag = unsafe { std::ptr::from_ref(&p).cast::<u64>().read() };
            assert_eq!(
                tag,
                match k {
                    1 | 20 => 0,
                    21 => 1,
                    _ => 2,
                }
            );
            if let Some(v) = p {
                assert!(std::ptr::eq(v.book, &book));
                assert_eq!(v.user, key);
                let ids: Vec<_> = v.ids.collect();
                if k == 21 {
                    assert_eq!(ids, [0, u64::MAX]);
                } else {
                    assert!(ids.is_empty());
                }
            }
        }
    }

    #[test]
    fn multiple_tree_levels() {
        exercise(Index::Tree((1..=21).map(entry).collect()))
    }

    #[test]
    fn wrapped_sorted_deque() {
        let mut d = VecDeque::with_capacity(21);
        d.extend((0..21).map(entry));
        d.pop_front();
        d.push_back(entry(21));
        assert_eq!(d.as_slices().1.len(), 1);
        exercise(Index::Small(d))
    }
}
