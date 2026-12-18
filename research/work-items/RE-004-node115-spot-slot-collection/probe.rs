//! RE-004 #3908. Rebuild the ordered spot ID snapshot from owner slot indices.
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::hint::black_box;

type Address = [u8; 20];
type Descriptor<'a> = (usize, &'a Book);

#[repr(C)]
struct User {
    unknown: [u64; 8],
    slots: BTreeSet<usize>,
}

#[allow(dead_code)] // Constructed by the tests. The comparison takes an existing book.
enum Owners {
    Tree(BTreeMap<Address, User>),
    Ring(VecDeque<(Address, User)>),
}
#[inline(never)]
fn search(rows: &VecDeque<(Address, User)>, key: &Address) -> Result<usize, usize> {
    rows.binary_search_by(|r| r.0.cmp(key))
}

#[repr(C)]
pub struct Book {
    orders: Index,
    slab: Vec<Order>,
    padding: [u64; 10],
    by_owner: Owners,
}

#[repr(C)]
struct Index {
    entries: Vec<[u64; 3]>,
    rest: [usize; 13],
}
#[repr(C)]
struct Order {
    state: u32,
    rest: [u8; 188],
    reduce: u8,
    gap: [u8; 17],
    side: bool,
    pad: [u8; 29],
    id: u64,
    owner: Address,
}
type Item = (usize, u64);
#[inline(never)]
fn find(index: &Index, hash: u64, key: &u64) -> Option<usize> {
    // Keep the hash and key borrow visible across this logical lookup.
    // Linear search models unique keys, not the hash table implementation.
    black_box((index, hash, key));
    index.entries.iter().position(|row| row[1] == *key)
}

#[inline]
fn lookup(book: &Book, owner: Address, id: u64) -> Option<&Order> {
    let index = &book.orders;
    let entries = &index.entries;
    let i = index_of(index, &id)?;
    let order = book.slab.get(entries[i][2] as usize)?;
    if order.state == 2 || order.owner != owner {
        return None;
    }
    Some(order)
}

#[inline]
fn index_of(index: &Index, id: &u64) -> Option<usize> {
    match index.entries.as_slice() {
        [] => None,
        [x] => (*id == x[1]).then_some(0),
        _ => find(
            index,
            id.wrapping_mul(0xf1357aea2e62a9c5).rotate_left(20),
            id,
        ),
    }
}
#[inline(never)]
fn convert(book: &Book, owner: Address) -> Option<impl Iterator<Item = &Order>> {
    let user = match &book.by_owner {
        Owners::Tree(rows) => rows.get(&owner)?,
        Owners::Ring(rows) => &rows.get(search(rows, &owner).ok()?)?.1,
    };
    let slab = &book.slab;
    let ids: BTreeSet<u64> = user
        .slots
        .iter()
        .filter_map(move |&slot| {
            let order = slab.get(slot)?;
            (order.state != 2 && order.reduce != 1).then_some(order.id)
        })
        .collect();
    Some(
        ids.into_iter()
            .filter_map(move |id| lookup(book, owner, id)),
    )
}

#[inline(never)]
fn rollover<I: Iterator<Item = Item>>(s: &mut I) -> Option<Item> {
    s.next()
}

fn stream<'a>(
    rows: Vec<Descriptor<'a>>,
    meta: &'a Vec<[u64; 4]>,
    owner: &'a Address,
    context: &'a u64,
) -> impl Iterator<Item = Item> + 'a {
    rows.into_iter().flat_map(move |(index, d)| {
        let row = &meta[index];
        let pair = *row.first_chunk::<2>().unwrap();
        let values = convert(d, *owner);
        let ctx = *context;
        values
            .into_iter()
            .flatten()
            .filter(move |s| pair[(!s.side) as usize] == ctx)
            .map(move |s| (index, s.id))
    })
}

pub fn root<'a>(
    rows: Vec<Descriptor<'a>>,
    meta: &'a Vec<[u64; 4]>,
    owner: &'a Address,
    context: &'a u64,
) -> Option<Item> {
    let mut it = stream(rows, meta, owner, context);
    rollover(black_box(&mut it))
}
#[inline(never)]
// Additional roots keep the sort and growth routines shared across call sites.
fn sorted(v: &[u64]) -> BTreeSet<u64> {
    v.iter().copied().collect()
}
#[inline(never)]
fn reserve(v: &mut Vec<u64>, len: usize) {
    v.reserve(len)
}
#[inline(never)]
fn grow(v: &mut Vec<u8>, len: usize) {
    v.reserve(len)
}
fn main() {
    black_box(sort::sort as fn(_));
    black_box(reserve as fn(_, _));
    black_box(grow as fn(_, _));
    black_box(sorted as fn(_) -> _);
    black_box(root as fn(_, _, _, _) -> _);
}

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};
    fn user(slots: &[usize]) -> User {
        User {
            slots: slots.iter().copied().collect(),
            unknown: [0; 8],
        }
    }
    const KEY: Address = [9; 20];
    fn book(use_ring: bool) -> Book {
        let row = user(&[0, 1, 2, 3, 4, 5, usize::MAX]);
        let by_owner = if use_ring {
            let mut q = VecDeque::with_capacity(4);
            q.push_front(([8; 20], user(&[])));
            q.push_back((KEY, row));
            q.push_back(([10; 20], user(&[])));
            assert_eq!(q.as_slices().1.len(), 2);
            Owners::Ring(q)
        } else {
            Owners::Tree(BTreeMap::from([(KEY, row)]))
        };
        let slab = [100u64, 25, 90, 8, 2, 8]
            .into_iter()
            .enumerate()
            .map(|(k, id)| Order {
                state: if k == 2 { 2 } else { 0 },
                rest: [0; 188],
                reduce: if k == 1 { 1 } else { 0 },
                gap: [0; 17],
                side: false,
                pad: [0; 29],
                id,
                owner: KEY,
            })
            .collect();
        Book {
            orders: Index {
                entries: vec![[0, 8, 3], [0, 100, 0], [0, 90, 2], [0, 25, 1], [0, 2, 4]],
                rest: [0; 13],
            },
            slab,
            padding: [0; 10],
            by_owner,
        }
    }
    #[test]
    fn order_snapshot() {
        assert_eq!(offset_of!(Order, reduce), 0xc0);
        assert_eq!(offset_of!(Order, id), 0xf0);
        assert_eq!(size_of::<(Address, User)>(), 112);
        assert_eq!(offset_of!(Book, by_owner), 0xe8);
        for ring in [false, true] {
            let mut b = book(ring);
            assert!(convert(&b, [7; 20]).is_none());
            if ring {
                assert_eq!(convert(&b, [8; 20]).unwrap().count(), 0);
            }
            assert_eq!(
                convert(&b, KEY).unwrap().map(|o| o.id).collect::<Vec<_>>(),
                [2, 8, 100]
            );
            b.slab[4].owner[19] = 1;
            b.slab[0].reduce = 2;
            assert_eq!(
                convert(&b, KEY).unwrap().map(|o| o.id).collect::<Vec<_>>(),
                [8, 100]
            );
        }
    }

    #[test]
    fn boundary_snapshots() {
        assert_eq!(offset_of!(Book, slab), 0x80);
        assert_eq!(offset_of!(User, slots), 0x40);
        assert_eq!(size_of::<Order>(), 0x110);
        // Exercise both sides of insertion sort's length 20 boundary, growth,
        // internal tree nodes, duplicates and the unsigned sign boundary.
        for len in [0, 1, 4, 5, 11, 12, 20, 21, 22, 129] {
            let mut b = book(false);
            let slots = (0..=len).chain([usize::MAX]).collect::<Vec<_>>();
            b.by_owner = Owners::Tree(BTreeMap::from([(KEY, user(&slots))]));
            b.slab.clear();
            b.orders.entries.clear();
            let mut expected = Vec::new();
            for k in 0..len {
                let id = match k {
                    0 => u64::MAX,
                    1 => 0,
                    2 => 1 << 63,
                    _ => (len - k) as u64,
                };
                b.slab.push(Order {
                    state: 1,
                    rest: [0; 188],
                    reduce: 0,
                    gap: [0; 17],
                    side: true,
                    pad: [0; 29],
                    id,
                    owner: KEY,
                });
                b.orders.entries.push([0, id, k as u64]);
                expected.push(id);
            }
            expected.sort_unstable();
            assert_eq!(
                convert(&b, KEY).unwrap().map(|o| o.id).collect::<Vec<_>>(),
                expected
            );
            for o in &mut b.slab {
                o.reduce = 1;
            }
            assert_eq!(convert(&b, KEY).unwrap().count(), 0);
        }
    }
}
