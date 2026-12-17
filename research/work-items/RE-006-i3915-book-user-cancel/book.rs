//! RE-006. Per-user cancellation reached from both reason-14 sweeps.
//! The sorted deque and tree share a projected 88-byte user state.
#[cfg(not(test))]
use std::hint::black_box;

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
#[repr(C)]
pub struct Value(std::mem::ManuallyDrop<Vec<u64>>, [u64; 8]);
impl Drop for Value {
    #[inline(never)]
    fn drop(&mut self) {
        // This models only the first owned field of the opaque destructor.
        // SAFETY: this is the unique drop of the live vector in field zero.
        std::hint::black_box(&mut *self);
        unsafe { std::mem::ManuallyDrop::drop(&mut self.0) }
    }
}
pub enum Map {
    Small(VecDeque<(User, Value)>),
    Tree(BTreeMap<User, Value>),
}
#[repr(C)]
pub struct Book {
    prefix: [u64; 16],
    slots: [u64; 13],
    users: Map,
    tail: [u64; 3],
}

#[inline(always)]
fn find(d: &VecDeque<(User, Value)>, u: &User) -> Result<usize, usize> {
    d.binary_search_by(|(k, _)| k.cmp(u))
}
#[inline(never)]
fn ids(v: &Value, slots: &[u64; 13], all: bool) -> BTreeMap<u64, ()> {
    // The filter inside the selector is unknown. Tests supply its result.
    #[cfg(not(test))]
    {
        black_box((v, slots, all));
        black_box(BTreeMap::new())
    }
    #[cfg(test)]
    {
        assert_eq!(slots[0], 42);
        assert_eq!(all, slots[1] != 0);
        v.0.iter().map(|&id| (id, ())).collect()
    }
}
#[inline(never)]
fn remove(map: &mut Map, u: &User) -> Option<Value> {
    #[cfg(not(test))]
    {
        black_box((map, u));
        black_box(None)
    }
    #[cfg(test)]
    {
        match map {
            Map::Tree(m) => m.remove(u),
            Map::Small(d) => find(d, u).ok().and_then(|i| d.remove(i)).map(|(_, v)| v),
        }
    }
}
type Journal = Vec<u64>;
#[inline(never)]
fn unlink(b: &mut Book, oid: u64, mut user: User, ex: &u64, j: &mut Journal, r: u8) {
    #[cfg(not(test))]
    {
        black_box((b, oid, &mut user, ex, j, r));
        if black_box(false) {
            panic!()
        }
    }
    #[cfg(test)]
    {
        assert_eq!(b.slots[0], 42);
        assert_eq!(user, [7; 20]);
        assert_eq!(r, 14);
        assert_eq!(*ex, 99);
        std::hint::black_box(&mut user);
        j.push(oid);
    }
}
#[no_mangle]
pub fn cancel(book: &mut Book, user: User, all: bool, ex: &u64, j: &mut Journal, r: u8) {
    let v = match &book.users {
        Map::Small(d) => find(d, &user).ok().and_then(|i| d.get(i)).map(|(_, v)| v),
        Map::Tree(m) => m.get(&user),
    };
    if let Some(v) = v {
        for (oid, _) in ids(v, &book.slots, all) {
            unlink(book, oid, user, ex, j, r);
        }
        if all {
            remove(&mut book.users, &user);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offsets() {
        assert_eq!(std::mem::size_of::<Value>(), 0x58);
        assert_eq!(std::mem::size_of::<Option<Value>>(), 0x58);
        assert_eq!(std::mem::offset_of!((User, Value), 1), 0x18);
        assert_eq!(std::mem::size_of::<(User, Value)>(), 0x70);
        assert_eq!(std::mem::offset_of!(Book, slots), 0x80);
        assert_eq!(std::mem::offset_of!(Book, users), 0xe8);
    }

    #[test]
    fn both_indices_forward_ordered_ids_before_optional_removal() {
        for tree in [false, true] {
            for all in [false, true] {
                let mut data = VecDeque::with_capacity(3);
                let entry = |k| {
                    (
                        [k; 20],
                        Value(std::mem::ManuallyDrop::new(vec![9, 1, 7]), [0; 8]),
                    )
                };
                data.extend([entry(0), entry(1), entry(2)]);
                data.pop_front();
                data.push_back(entry(7));
                let users = if tree {
                    Map::Tree(data.into_iter().collect())
                } else {
                    Map::Small(data)
                };
                let mut b = Book {
                    prefix: [0; 16],
                    slots: [0; 13],
                    users,
                    tail: [0; 3],
                };
                b.slots[0] = 42;
                b.slots[1] = all as u64;
                let mut events = vec![];
                for id in [6, 7, 7] {
                    cancel(&mut b, [id; 20], all, &99, &mut events, 14);
                }
                if all {
                    assert_eq!(events, [1, 7, 9])
                } else {
                    assert_eq!(events, [1, 7, 9, 1, 7, 9])
                }
            }
        }
    }
}
