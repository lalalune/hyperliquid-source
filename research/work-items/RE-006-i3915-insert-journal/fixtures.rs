use super::*;
use std::mem::{offset_of, size_of};
pub(super) unsafe fn wide_policy(_: &Wide, s: &Selector) -> [u64; 4] {
    response(s)
}
pub(super) unsafe fn narrow_policy(_: &Narrow, s: &Selector) -> [u64; 4] {
    response(s)
}
fn response(s: &Selector) -> [u64; 4] {
    assert_eq!(s.0, 2);
    assert_eq!(s.1, KEY);
    [(1 << 63) + 27 + u64::from(s.2), 1, 2, 3]
}
pub(super) unsafe fn build_row(m: u64, o: &Order, id: u64, d: &Dex) -> Row {
    assert_eq!(m / 10000, d.0[0]);
    assert_eq!(o.side, 0);
    Row::sample(id)
}
pub(super) unsafe fn metadata(flag: u8, b: u64, a: u64, zero: u64) -> Digest {
    assert_eq!((flag, b, a, zero), (25, 31, 45, 0));
    std::array::from_fn(|i| i as u8 + 1)
}
const KEY: User = [0x6f; 20];
fn state<const N: usize>() -> State<N> {
    State {
        mode: 1,
        pad: 0,
        a: 45,
        gap: [0; 3],
        b: 31,
        spare: 0,
        next: 123,
        rest: [0; 4],
        stamp: [0x5e; 12],
        tail: [0; N],
        dexes: vec![Dex([0; 162]), Dex([1; 162])],
        opaque: [0; 50],
        users: IndexMap::new(),
        unused: [0; 0xd0 - size_of::<IndexMap<User, [u64; 8]>>()],
        counts: L1Map::default(),
        between: 0,
        limit: 99,
        total: 0,
        end: [0; 0x12a],
        flag: 25,
    }
}
fn book(market: u64) -> Book {
    Book {
        before: [0; 29],
        accounts: L1Map::default(),
        gap: 0,
        market,
    }
}
#[test]
fn layout() {
    assert_eq!(size_of::<Order>(), 216);
    assert_eq!(size_of::<Option<Stored>>(), 216);
    assert_eq!(offset_of!(Order, side), 0xa0);
    assert_eq!(offset_of!(Order, children), 0x30);
    assert_eq!(offset_of!(Order, rows), 0x58);
    assert_eq!(offset_of!(Orders, by_id), 0x20);
    assert_eq!(offset_of!(Book, accounts), 0xe8);
    assert_eq!(offset_of!(Book, market), 0x110);
    assert_eq!(offset_of!(Wide, flag), 0x170a);
    assert_eq!(offset_of!(Narrow, flag), 0xb9a);
    assert_eq!(offset_of!(Wide, counts), 0x15a8);
    assert_eq!(offset_of!(Narrow, counts), 0xa38);
    assert_eq!(size_of::<Journal>(), 696);
    assert_eq!(size_of::<Row>(), 168);
    assert_eq!(offset_of!(Posted, extra), 0xa8);
    assert_eq!(offset_of!(Posted, stamp), 0xe0);
    assert_eq!(offset_of!(Posted, user), 0xec);
    assert_eq!(offset_of!(Posted, value), 0x101);
    assert_eq!(offset_of!(Posted, last), 0x121);
}
#[test]
fn insert_pairs() {
    exercise(high);
    exercise(low);
}
type Insert<const N: usize> =
    fn(&mut Book, u64, Order, &User, &mut State<N>, &mut Vec<Journal>) -> Reply;
fn exercise<const N: usize>(f: Insert<N>) {
    for market in [9999, 10000, 19999] {
        for mode in [0, 1, 2, u32::MAX] {
            for next in [0, 123, u64::MAX - 1, u64::MAX] {
                for spare in 0..=2 {
                    let mut state = state();
                    state.next = next;
                    state.mode = mode;
                    state.counts.insert(KEY, 9);
                    state.users.insert(KEY, [u64::MAX; 8]);
                    state.total = u64::MAX - 1;
                    state.limit = u64::MAX;
                    let mut book = book(market);
                    let mut log = Vec::with_capacity(1 + spare);
                    log.push(Journal::Small([7; 9]));
                    let order = Order {
                        children: vec![1, 2],
                        rows: Some(vec![[1; 4]]),
                        ..Order::default()
                    };
                    assert_eq!(
                        f(&mut book, market, order, &KEY, &mut state, &mut log),
                        Reply::Inserted(next)
                    );
                    assert_eq!(state.next, next.saturating_add(1));
                    assert_eq!(state.users[&KEY][4], u64::MAX);
                    assert_eq!(state.total, u64::MAX);
                    assert_eq!(state.counts.get(&KEY), Some(&10));
                    let Stored::Plain(kept) =
                        book.accounts.get(&KEY).unwrap().by_id.get(&next).unwrap()
                    else {
                        panic!()
                    };
                    assert_eq!(kept.children, [1, 2]);
                    let [
                        Journal::Small(before),
                        Journal::Change(Update::Post(post)),
                        Journal::Change(Update::End),
                    ] = log.as_slice()
                    else {
                        panic!()
                    };
                    assert_eq!(*before, [7; 9]);
                    assert_eq!(post.user, KEY);
                    assert_eq!(post.row.key(), next);
                    assert_eq!(post.stamp, state.stamp);
                    assert_eq!((post.active, post.last), (1, 0));
                    assert!(post.extra.is_none());
                    assert_eq!(
                        post.value,
                        if mode == 1 {
                            std::array::from_fn(|i| i as u8 + 1)
                        } else {
                            [0; 32]
                        }
                    );
                    assert_eq!(
                        f(
                            &mut book,
                            market,
                            Order::default(),
                            &KEY,
                            &mut state,
                            &mut log
                        ),
                        Reply::UserFull
                    );
                    assert_eq!(log.len(), 3);
                }
            }
        }
    }
}
#[test]
fn no_publish_on_reject() {
    let mut s = state();
    let mut b = book(10000);
    let mut v = vec![];
    let rejected = Order {
        side: 1,
        ..Order::default()
    };
    assert_eq!(
        low(&mut b, 10000, rejected, &KEY, &mut s, &mut v),
        Reply::Policy(110000, [(1 << 63) + 28, 1, 2, 3])
    );
    s.limit = 0;
    assert_eq!(
        low(&mut b, 10000, Order::default(), &KEY, &mut s, &mut v),
        Reply::Full
    );
    assert_eq!(
        low(&mut b, 9999, Order::default(), &KEY, &mut s, &mut v),
        Reply::Market
    );
    assert!(
        v.is_empty()
            && s.users.is_empty()
            && s.counts.get(&KEY).is_none()
            && b.accounts.get(&KEY).is_none()
    );
    assert_eq!((s.next, s.total), (123, 0));
}

// Saturation can reuse the old id. This is a model boundary exercise,
// not a claim that the surrounding system permits id exhaustion.
#[test]
fn repeated_id_and_replaced_allocations() {
    let mut s = state();
    s.next = u64::MAX;
    let mut b = book(0);
    let mut v = vec![];
    for n in 0..3 {
        let o = Order {
            kind: Kind::Second,
            children: vec![n],
            rows: Some(vec![[n; 4]]),
            ..Order::default()
        };
        assert_eq!(
            high(&mut b, 0, o, &KEY, &mut s, &mut v),
            Reply::Inserted(u64::MAX)
        );
        let Stored::Plain(saved) = b.accounts.get(&KEY).unwrap().by_id.get(&u64::MAX).unwrap()
        else {
            panic!()
        };
        assert_eq!(saved.children, [n]);
    }
    assert_eq!(
        (s.next, s.total, s.users[&KEY][4], v.len()),
        (u64::MAX, 3, 3, 6)
    );
}

#[test]
fn dex_boundary() {
    let mut s = state();
    let mut b = book(20000);
    let mut v = vec![];
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        low(&mut b, 20000, Order::default(), &KEY, &mut s, &mut v)
    }));
    assert!(result.is_err());
    assert_eq!((s.next, s.total), (124, 0));
    assert!(v.is_empty() && s.users.is_empty() && b.accounts.get(&KEY).is_none());
}
