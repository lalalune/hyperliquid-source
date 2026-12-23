//! Two collects of the same form: order ids of the live slab entries named by an id set, then the keys of an
//! L1Map. Book, Slab and Order are layout models; two instances are needed (with one, the Vec collect is
//! inlined into BTreeSet::from_iter).
use std::collections::BTreeSet;
use std::hint::black_box;
use ext::L1Map;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

pub enum Entry<T> {
    Vacant(usize),
    Occupied(T),
}

pub struct Slab<T> {
    entries: Vec<Entry<T>>,
    len: usize,
    next: usize,
}

impl<T> Slab<T> {
    pub fn get(&self, key: usize) -> Option<&T> {
        match self.entries.get(key) {
            Some(Entry::Occupied(v)) => Some(v),
            _ => None,
        }
    }
}

#[repr(C)]
pub struct Order {
    pub a: Option<u32>,
    pub pad: [u64; 29],
    pub oid: u64,
    pub rest: [u64; 3],
}

pub struct Book {
    pub slab: Slab<Order>,
    pub set: BTreeSet<usize>,
    pub map: L1Map<u64, [u64; 27]>,
}

#[inline(never)]
pub fn ids_a(book: &Book) -> BTreeSet<u64> {
    book.set.iter().filter_map(|&i| book.slab.get(i)).map(|o| o.oid).chain(book.map.keys().copied()).collect()
}

#[inline(never)]
pub fn ids_b(book: &Book) -> BTreeSet<u64> {
    book.set.iter().filter_map(|&i| book.slab.get(i)).map(|o| o.oid).chain(book.map.keys().copied()).collect()
}

fn main() {
    let b: &Book = black_box(Box::leak(Box::new(Book {
        slab: Slab { entries: Vec::new(), len: 0, next: 0 },
        set: BTreeSet::new(),
        map: L1Map::Small(Default::default()),
    })));
    black_box(ids_a as fn(&Book) -> BTreeSet<u64>);
    black_box(ids_b as fn(&Book) -> BTreeSet<u64>);
    black_box(&b.set);
    black_box((b.slab.len, b.slab.next));
    assert_eq!(std::mem::size_of::<Entry<Order>>(), 0x110);
    assert_eq!(std::mem::offset_of!(Order, oid), 0xf0);
    assert_eq!(std::mem::size_of::<(u64, [u64; 27])>(), 0xe0);
}
