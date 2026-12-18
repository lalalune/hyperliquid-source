//! RE-006 perpetual-order children. Adapted from MIT RE-006-i3915-children. Allocator projection from RE-006-i3915-combined-ids.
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
            unsafe { _rjem_sdallocx(p, layout.size(), flags(layout)) };
        }
    }
}
#[repr(C)]
pub struct Row {
    first: Vec<u8>,
    second: Vec<u8>,
    children: Vec<Row>,
    last: Vec<u8>,
    opaque: [u64; 9],
}

#[path = "../../../src/node115-base/src/l1_map.rs"]
mod l1_map;
use hl_i3908_b11_one::{FastMap, spot_index};
use l1_map::L1Map;
type User = [u8; 20];
#[derive(Clone, Copy)]
#[repr(C)]
struct Secondary(u64, [u64; 26]);
#[repr(C)]
pub struct UserState([u64; 4], L1Map<u64, Secondary>, [u64; 3]);
#[repr(C)]
pub struct Slot(u32, [u8; 268]);
#[repr(C)]
pub struct Book {
    index: FastMap<usize>,
    pad: [u8; 128 - std::mem::size_of::<FastMap<usize>>()],
    slab: Vec<Slot>,
    other: [u64; 10],
    users: L1Map<User, UserState>,
    unknown: usize,
    market: usize,
}
type Extra = usize;
#[cfg(not(test))]
// Archive-only contracts for the three unresolved builders. All must return
// owned rows. The slab builder additionally writes one trailing word.
unsafe extern "Rust" {
    fn render_trigger(b: &Book, v: &[u64; 26], user: User, id: u64, extra: &Extra) -> Row;
    fn render_trailing(index: usize, v: &Secondary, id: u64, extra: &Extra) -> Row;
    fn render_slab(b: &Book, v: &Slot, extra: &Extra) -> (Row, u64);
}
#[inline(never)]
fn trigger(b: &Book, v: &[u64; 26], user: User, id: u64, extra: &Extra) -> Row {
    unsafe { render_trigger(b, v, user, id, extra) }
}
#[inline(never)]
fn trailing(index: usize, v: &Secondary, id: u64, extra: &Extra) -> Row {
    unsafe { render_trailing(index, v, id, extra) }
}
#[inline(never)]
fn regular(b: &Book, v: &Slot, extra: &Extra) -> (Row, u64) {
    unsafe { render_slab(b, v, extra) }
}

#[unsafe(no_mangle)]
pub fn collect_ids(slice: &[u64], book: &Book, user: &User, extra: &Extra) -> Vec<Row> {
    slice
        .iter()
        .filter_map(move |&id| {
            if let Some(v) = book.users.get(user).and_then(|u| u.1.get(&id)) {
                return Some(secondary(book, v, *user, id, extra));
            }
            let ix = *spot_index(&book.index, &id)?;
            let slot = book.slab.get(ix)?;
            if slot.0 == 2 {
                return None;
            }
            Some(regular(book, slot, extra).0)
        })
        .collect()
}
#[inline(always)]
fn secondary(book: &Book, v: &Secondary, user: User, id: u64, extra: &Extra) -> Row {
    if v.0 as u32 == 2 {
        trigger(book, &v.1, user, id, extra)
    } else {
        trailing(book.market, v, id, extra)
    }
}
#[unsafe(no_mangle)]
pub fn release(v: Vec<Row>) {
    drop(v);
}

#[cfg(test)]
fn fixture(value: u64) -> Row {
    Row {
        first: vec![],
        second: vec![],
        children: vec![],
        last: vec![],
        opaque: [value; 9],
    }
}
#[cfg(test)]
unsafe fn render_trigger(_: &Book, v: &[u64; 26], user: User, id: u64, _: &Extra) -> Row {
    assert_eq!(user, [3; 20]);
    assert!(id == u64::MAX || id == 3);
    fixture(v[0])
}
#[cfg(test)]
unsafe fn render_trailing(index: usize, v: &Secondary, _: u64, _: &Extra) -> Row {
    assert_eq!(index, 19);
    fixture(v.0)
}
#[cfg(test)]
unsafe fn render_slab(_: &Book, slot: &Slot, _: &Extra) -> (Row, u64) {
    (fixture(slot.0.into()), u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, VecDeque};
    use std::mem::{offset_of, size_of};

    #[test]
    fn layout() {
        assert_eq!(offset_of!(Book, slab), 0x80);
        assert_eq!(offset_of!(Book, users), 0xe8);
        assert_eq!(offset_of!(Book, market), 0x110);
        assert_eq!(size_of::<Slot>(), 272);
        assert_eq!(size_of::<UserState>(), 88);
        assert_eq!(size_of::<(User, UserState)>(), 112);
        assert_eq!(offset_of!(UserState, 1), 32);
        assert_eq!(size_of::<(u64, Secondary)>(), 224);
        assert_eq!(offset_of!(Secondary, 1), 8);
        assert_eq!(size_of::<Row>(), 168);
        assert_eq!(size_of::<Option<Row>>(), 168);
        assert_eq!(offset_of!(Row, children), 48);
        assert_eq!(size_of::<(Row, u64)>(), 176);
    }

    #[test]
    fn lookup_precedence_and_fallback() {
        let user = [3; 20];
        for outer in [false, true] {
            for inner in [false, true] {
                let items = [
                    (3, Secondary(0x1_0000_0002, [33; 26])),
                    (7, Secondary(1, [0; 26])),
                    (u64::MAX, Secondary(2, [99; 26])),
                ];
                let mapped = if inner {
                    L1Map::Large(BTreeMap::from(items))
                } else {
                    L1Map::Small(VecDeque::from(items))
                };
                let value = UserState([0; 4], mapped, [0; 3]);
                let users = if outer {
                    L1Map::Large(BTreeMap::from([(user, value)]))
                } else {
                    L1Map::Small(VecDeque::from([(user, value)]))
                };
                let b = Book {
                    index: [(7, 0), (8, 1), (9, 2), (10, 3), (11, usize::MAX)]
                        .into_iter()
                        .collect(),
                    slab: vec![Slot(12, [0; 268]), Slot(2, [0; 268]), Slot(0, [0; 268])],
                    users,
                    unknown: 0,
                    market: 19,
                    pad: [0; 128 - size_of::<FastMap<usize>>()],
                    other: [0; 10],
                };
                let values = |ids: &[u64], u: &User| {
                    collect_ids(ids, &b, u, &1)
                        .into_iter()
                        .map(|v| v.opaque[0])
                        .collect::<Vec<_>>()
                };
                assert!(values(&[], &user).is_empty());
                assert_eq!(values(&[3, 7, 3], &user), [33, 1, 33]);
                assert!(values(&[0, 8, 10, 11], &user).is_empty());
                assert_eq!(
                    values(&[7, 8, 9, u64::MAX, 0, 7, 9, 7], &user),
                    [1, 0, 99, 1, 0, 1]
                );
                assert_eq!(values(&[7, 8, 9, u64::MAX], &[4; 20]), [12, 0]);
            }
        }
    }
}
