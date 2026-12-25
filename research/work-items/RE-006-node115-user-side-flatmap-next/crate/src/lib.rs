//! RE-006 user-side FlatMap, FlatMap::next variant. Same model as RE-006-node115-user-side-flatmap
//! (Book, Slot and ByUser layout model; Sided side filter over the flattened Option of a book's
//! user-filtered id map) with one change to the opaque stand-in lookup (for the out-of-line
//! 0x58ef290, not compared): it sits in the module of Sided, so that at codegen-units 2 it shares
//! the codegen unit of FlatMap::next, and its by-value user argument escapes (black_box(&user)), as
//! the real lookup keeps the user in the iterator it returns. With both, the rebuilt
//! FlatMap::next (node 115 0x5acf660) calls the back and_then_or_clear instead of tail-calling it
//! and drops a dead temporary store. Names are not established. Static analysis only; never run. MIT.
use hl_i3908_b11_one::{spot_index, FastMap};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
type User = [u8; 20];
#[repr(C)]
pub struct Slot {
    state: u32,
    gap: [u8; 172],
    a: u64,
    skip: [u8; 26],
    pub flag: bool,
    skip2: [u8; 13],
    b: u64,
    skip3: u64,
    pub c: u64,
    user: User,
}
#[repr(C)]
pub struct Book {
    index: FastMap<usize>,
    skip: [u8; 128 - std::mem::size_of::<FastMap<usize>>()],
    slots: Vec<Slot>,
}
#[repr(C)]
struct ByUser<'a>(&'a Book, User);
impl<'a> ByUser<'a> {
    #[inline(always)]
    fn get(&self, id: u64) -> Option<&'a Slot> {
        let book = self.0;
        let user = self.1;
        let i = *spot_index(&book.index, &id)?;
        let order = book.slots.get(i)?;
        if order.state == 2 || order.user != user {
            return None;
        }
        Some(order)
    }
}
pub struct Entry {
    sides: [u64; 2],
    rest: [u64; 2],
}
pub use sided::lookup;
#[inline]
pub fn make<'a>(book: &'a Book, user: User, sides: [u64; 2], v: u64, x: u64) -> Sided<impl Iterator<Item = &'a Slot> + 'a> {
    Sided { it: lookup(book, user).into_iter().flatten(), sides, v, x }
}
#[no_mangle]
pub fn probe3(book: &Book, user: User) {
    sided::discard(make(book, user, [0; 2], 0, 0))
}
pub fn rows<'a>(
    pairs: Vec<(usize, &'a Book)>,
    entries: &'a Vec<Entry>,
    user: &'a User,
    v: &'a u64,
) -> impl Iterator<Item = (u64, u64)> + 'a {
    pairs.into_iter().flat_map(move |(i, k)| {
        let sides = entries[i].sides;
        Sided { it: lookup(k, *user).into_iter().flatten(), sides, v: *v, x: i as u64 }
    })
}
#[no_mangle]
pub fn probe<'a>(pairs: Vec<(usize, &'a Book)>, entries: &'a Vec<Entry>, user: &'a User, v: &'a u64) -> Vec<(u64, u64)> {
    rows(pairs, entries, user, v).collect()
}
#[no_mangle]
pub fn probe2<'a>(pairs: Vec<(usize, &'a Book)>, entries: &'a Vec<Entry>, user: &'a User, v: &'a u64) -> Vec<(u64, u64)> {
    rows(pairs, entries, user, v).collect()
}

pub mod sided {
    use super::{Book, Slot, User};
    #[inline(never)]
    pub fn lookup<'a>(book: &'a Book, user: User) -> Option<impl Iterator<Item = &'a Slot> + 'a> {
        std::hint::black_box(&user);
        std::hint::black_box(None::<std::collections::BTreeMap<u64, ()>>).map(move |m| {
            let by = super::ByUser(book, user);
            m.into_iter().filter_map(move |(id, _)| by.get(id))
        })
    }

    #[inline(never)]
    pub fn discard<T>(t: T) {
        drop(t)
    }
    pub struct Sided<I> {
        pub it: I,
        pub sides: [u64; 2],
        pub v: u64,
        pub x: u64,
    }
    impl<'a, I: Iterator<Item = &'a Slot>> Iterator for Sided<I> {
        type Item = (u64, u64);
        fn next(&mut self) -> Option<(u64, u64)> {
            let s = self.it.find(|s| self.sides[!s.flag as usize] == self.v)?;
            Some((self.x, s.c))
        }
    }
}
use sided::Sided;
