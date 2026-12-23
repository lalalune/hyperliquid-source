//! Static compilation witness for the spot metadata outer iterator.
//! Compare rollover, the three-path order poll, and inner drop glue.
use std::collections::{BTreeMap, BTreeSet};
use std::hint::black_box;

type Address = [u8; 20];
type Descriptor<'a> = (usize, &'a Book);

#[path = "l1/src/spot_meta.rs"]
mod spot_meta;

#[repr(C)]
struct User {
    unknown: [u64; 8],
    ids: BTreeSet<u64>,
}

// Tree arm only. The converter also has a circular-buffer arm in #115.
#[repr(C)]
pub struct Book {
    orders: Index,
    slab: Vec<Order>,
    padding: [u64; 10],
    by_owner: BTreeMap<Address, User>,
}

#[repr(C)]
struct Index {
    entries: Vec<[u64; 3]>,
    rest: [usize; 13],
}
#[repr(C)]
struct Order {
    state: u32,
    rest: [u8; 206],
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
    let user = book.by_owner.get(black_box(&owner))?;
    Some(
        user.ids
            .clone()
            .into_iter()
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
        let row = spot_meta::spot(meta, index);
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
fn main() {
    black_box(root as fn(_, _, _, _) -> _);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of, size_of_val};
    const OWNER: Address = [11; 20];
    fn book(ids: &[u64]) -> Book {
        let user = User {
            unknown: [0; 8],
            ids: ids.iter().copied().collect(),
        };
        let entries = ids
            .iter()
            .enumerate()
            .map(|(i, &id)| [0, id, i as u64])
            .collect();
        let slab = ids
            .iter()
            .map(|&id| Order {
                state: 0,
                rest: [0; 206],
                side: false,
                pad: [0; 29],
                id,
                owner: OWNER,
            })
            .collect();
        Book {
            orders: Index {
                entries,
                rest: [0; 13],
            },
            slab,
            padding: [0; 10],
            by_owner: BTreeMap::from([(OWNER, user)]),
        }
    }
    #[test]
    fn layout() {
        assert_eq!(size_of::<Descriptor>(), 16);
        assert_eq!(size_of::<Option<Item>>(), 24);
        assert_eq!(offset_of!(Book, by_owner), 0xe8);
        assert_eq!(offset_of!(Book, slab), 0x80);
        assert_eq!(offset_of!(User, ids), 0x40);
        assert_eq!(size_of::<User>(), 88);
        assert_eq!(size_of::<Order>(), 0x110);
        assert_eq!(offset_of!(Order, side), 0xd2);
        assert_eq!(offset_of!(Order, id), 0xf0);
        assert_eq!(offset_of!(Order, owner), 0xf8);
        assert_eq!(size_of_val(&convert(&book(&[7]), OWNER)), 104);
        let meta = vec![];
        assert_eq!(size_of_val(&stream(vec![], &meta, &OWNER, &0)), 0x2e8);
    }
    #[test]
    fn drain_before_advancing() {
        let b = book(&[0, u64::MAX]);
        let empty = book(&[]);
        let meta = vec![[1, 9, 3, 4], [5, 9, 7, 8]];
        let mut it = stream(vec![(1, &b), (1, &empty), (0, &b)], &meta, &OWNER, &9);
        for expected in [(1, 0), (1, u64::MAX), (0, 0), (0, u64::MAX)] {
            assert_eq!(rollover(&mut it), Some(expected));
        }
        assert_eq!(rollover(&mut it), None);
        assert_eq!(root(vec![(0, &b)], &meta, &[12; 20], &9), None);
        assert_eq!(root(vec![], &meta, &OWNER, &9), None);
    }
    #[test]
    fn bounds_consumes_one_descriptor() {
        let b = book(&[1, 2]);
        let meta = vec![[0; 4]];
        for bad in [1, usize::MAX] {
            let mut it = stream(vec![(0, &b), (bad, &b), (0, &b)], &meta, &OWNER, &0);
            assert_eq!(rollover(&mut it), Some((0, 1)));
            assert_eq!(rollover(&mut it), Some((0, 2)));
            assert!(
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| rollover(&mut it)))
                    .is_err()
            );
            assert_eq!(rollover(&mut it), Some((0, 1)));
        }
    }
    #[test]
    fn order_filter() {
        let meta = vec![[1, 2, 3, 4]];
        for side in [false, true] {
            for token in 0..=4 {
                let mut b = book(&[5]);
                b.slab[0].side = side;
                b.slab[0].id = 77;
                let expected = if side { 1 } else { 2 };
                assert_eq!(
                    root(vec![(0, &b)], &meta, &OWNER, &token),
                    (token == expected).then_some((0, 77))
                );
            }
        }
        let mut b = book(&[1, 2, 3, 4, 5]);
        b.orders.entries[0][2] = 5;
        b.slab[1].state = 2;
        b.slab[2].owner[19] ^= 1;
        b.orders.entries[3][1] = 11;
        b.slab[4].state = 1;
        assert_eq!(root(vec![(0, &b)], &meta, &OWNER, &2), Some((0, 5)));
        b.slab[4].owner[0] ^= 1;
        assert_eq!(root(vec![(0, &b)], &meta, &OWNER, &2), None);
    }
}
