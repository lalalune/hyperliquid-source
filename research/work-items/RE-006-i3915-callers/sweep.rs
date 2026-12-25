//! RE-006 #3915. Collect status-10 rows before cancelling any of them.
//! The field names are inferences. Unread ranges are deliberately opaque.
#![allow(dead_code)]
mod userrows;
use userrows::*;
mod record;
use record::{Data, Record};
#[cfg(not(test))]
mod jem;
#[repr(C)]
pub struct Book {
    before: [u64; 16],
    slab: Vec<Slab>,
    mid: [u64; 10],
    users: L1Map<User, UserState>,
    tail: [u64; 3],
}
#[repr(C)]
pub struct UserState {
    before: [u64; 4],
    orders: L1Map<u64, Value>,
    tail: [u64; 3],
}
#[repr(C)]
pub struct Slab {
    tag: u32,
    gap1: [u32; 25],
    status: u32,
    gap2: [u32; 33],
    id: u64,
    user: User,
}
#[cfg(not(test))]
unsafe extern "Rust" {
    fn cancel_perp_order(
        book: &mut Book,
        id: u64,
        u: User,
        meta: &u64,
        events: &mut Vec<Record>,
        why: u8,
    );
}
#[inline(never)]
unsafe fn remove(book: &mut Book, id: u64, u: User, meta: &u64, events: &mut Vec<Record>, why: u8) {
    unsafe { cancel_perp_order(book, id, u, meta, events, why) }
}
// Keep the reason argument visible at the call boundary.
#[no_mangle]
pub fn callback() -> unsafe fn(&mut Book, u64, User, &u64, &mut Vec<Record>, u8) {
    remove
}
#[no_mangle]
/// # Safety
/// The link must supply the Rust cancellation ABI for the book, context and
/// 696-byte journal projection. No node code runs in the comparison.
pub unsafe fn sweep(book: &mut Book, meta: &u64, events: &mut Vec<Record>) {
    let mut rows = Vec::new();
    for (&u, v) in book.users.iter() {
        rows.extend(
            v.orders
                .iter()
                .filter_map(|(id, o)| (o.status() == 10).then(|| Row(u, *id))),
        );
    }
    rows.extend(Live(book.slab.iter().enumerate()).filter_map(|(_i, s)| {
        (s.status == 10).then(|| {
            let id = s.id;
            Row(s.user, id)
        })
    }));
    for Row(u, id) in rows {
        unsafe { remove(book, id, u, meta, events, 2) }
    }
    events.push(Record::Nested(Data::None));
}
// Retain the slab index while skipping vacant entries. Its checked increment
// has an independent overflow path even though the caller discards the index.
struct Live<'a>(std::iter::Enumerate<std::slice::Iter<'a, Slab>>);
impl<'a> Iterator for Live<'a> {
    type Item = (usize, &'a Slab);
    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let (i, slot) = self.0.next()?;
            if slot.tag != 2 {
                return Some((i, slot));
            }
        }
    }
}
#[cfg_attr(inline_tree, inline(always))]
#[cfg_attr(not(inline_tree), inline(never))]
fn user_next<'a>(
    it: &mut std::collections::btree_map::Iter<'a, User, UserState>,
) -> Option<(&'a User, &'a UserState)> {
    it.next()
}
#[inline(never)]
fn order_next<'a>(
    it: &mut std::collections::btree_map::Iter<'a, u64, Value>,
) -> Option<(&'a u64, &'a Value)> {
    it.next()
}
#[cfg(test)]
use tests::cancel_perp_order;

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::{BTreeMap, VecDeque};
    use std::mem::{offset_of, size_of};
    thread_local! {
        static LOG: RefCell<Vec<(User,u64)>> = const {RefCell::new(Vec::new())};
    }

    // Capture only the projected callback ABI, then invalidate both sources.
    // If collection and mutation interleave, the expected later rows disappear.
    pub(super) unsafe fn cancel_perp_order(
        book: &mut Book,
        id: u64,
        u: User,
        meta: &u64,
        events: &mut Vec<Record>,
        why: u8,
    ) {
        assert_eq!(*meta, 42);
        assert_eq!(why, 2);
        assert!(events.len() == 1 && matches!(events[0], Record::Empty));
        LOG.with(|l| l.borrow_mut().push((u, id)));
        book.users = L1Map::Large(BTreeMap::new());
        book.slab.clear();
    }
    fn slot(id: u64, tag: u32, status: u32, user: u8) -> Slab {
        Slab {
            tag,
            gap1: [0; 25],
            status,
            gap2: [0; 33],
            id,
            user: [user; 20],
        }
    }
    fn value(tag: u32, plain: u32, alt: u32) -> Value {
        let mut v = Value {
            tag,
            pad: 0,
            words: [0; 26],
        };
        v.words[8] = 0xfeed_0000_0000_0000 | u64::from(plain);
        v.words[9] = 0xfeed_0000_0000_0000 | u64::from(alt);
        v
    }
    fn user(n: u8, orders: L1Map<u64, Value>) -> (User, UserState) {
        (
            [n; 20],
            UserState {
                before: [0; 4],
                orders,
                tail: [0; 3],
            },
        )
    }
    fn wrapped<T>(first: T, rest: impl IntoIterator<Item = T>) -> VecDeque<T> {
        let mut q: VecDeque<_> = rest.into_iter().collect();
        assert_eq!(q.len(), q.capacity());
        q.pop_front();
        q.push_back(first);
        assert!(!q.as_slices().1.is_empty());
        q
    }
    fn run(users: L1Map<User, UserState>, slab: Vec<Slab>, expected: &[(u8, u64)]) {
        let mut b = Book {
            before: [0; 16],
            slab,
            mid: [0; 10],
            users,
            tail: [0; 3],
        };
        let mut events = vec![Record::Empty];
        LOG.with(|l| l.borrow_mut().clear());
        unsafe { sweep(&mut b, &42, &mut events) }
        LOG.with(|l| {
            assert_eq!(
                *l.borrow(),
                expected
                    .iter()
                    .map(|&(u, id)| ([u; 20], id))
                    .collect::<Vec<_>>()
            )
        });
        assert_eq!(events.len(), 2);
        assert!(matches!(events[1], Record::Nested(Data::None)));
        // The active variants initialize both words in this rustc layout.
        let words = unsafe { std::ptr::from_ref(&events[1]).cast::<[u64; 2]>().read() };
        assert_eq!(words, [3, (1u64 << 63) + 2]);
    }
    #[test]
    fn layout() {
        assert_eq!(size_of::<Book>(), 0x120);
        assert_eq!(offset_of!(Book, slab), 0x80);
        assert_eq!(offset_of!(Book, users), 0xe8);
        assert_eq!(size_of::<(User, UserState)>(), 0x70);
        assert_eq!(offset_of!((User, UserState), 1), 0x18);
        assert_eq!(offset_of!(UserState, orders), 0x20);
        assert_eq!(size_of::<(u64, Value)>(), 0xe0);
        assert_eq!(size_of::<Row>(), 32);
        assert_eq!(offset_of!(Row, 1), 24);
        assert_eq!(size_of::<Slab>(), 0x110);
        assert_eq!(offset_of!(Slab, status), 0x68);
        assert_eq!(offset_of!(Slab, id), 0xf0);
        assert_eq!(offset_of!(Slab, user), 0xf8);
        assert_eq!(size_of::<Record>(), 696);
    }
    #[test]
    fn empty_still_appends() {
        run(L1Map::Large(BTreeMap::new()), vec![], &[]);
        run(
            L1Map::Small(VecDeque::new()),
            vec![slot(1, 2, 10, 1), slot(2, 0, 9, 1)],
            &[],
        );
    }
    #[test]
    fn wraps_alternate_status_duplicate_and_mutation() {
        let ring = wrapped(
            (u64::MAX, value(2, 11, 10)),
            [
                (4, value(0, 10, 0)),
                (0, value(0, 10, 9)),
                (1, value(2, 10, 9)),
                (2, value(1, 11, 10)),
            ],
        );
        let tree = BTreeMap::from([(9, value(0, 10, 0)), (4, value(2, 10, 10))]);
        let people = wrapped(
            user(8, L1Map::Large(tree)),
            [
                user(1, L1Map::Large(BTreeMap::new())),
                user(2, L1Map::Small(ring)),
            ],
        );
        run(
            L1Map::Small(people),
            vec![slot(1, 2, 10, 7), slot(4, 0, 10, 8), slot(6, 1, 10, 3)],
            &[(2, 0), (2, u64::MAX), (8, 4), (8, 9), (8, 4), (3, 6)],
        );
    }
    #[test]
    fn multi_node_trees_and_growth() {
        let users = (0..24)
            .rev()
            .map(|u| {
                let orders = (0..19).rev().map(|id| (id, value(1, 10, 0))).collect();
                user(u, L1Map::Large(orders))
            })
            .collect();
        let expected: Vec<_> = (0..24)
            .flat_map(|u| (0..19).map(move |id| (u, id)))
            .collect();
        run(L1Map::Large(users), vec![], &expected);
    }
}
