// Three fixed rows replace the unlinked map ABI. All fields are synthetic.
use std::cell::Cell;
thread_local! { static COUNT:Cell<usize>=const{Cell::new(0)}; }
unsafe fn report(kind: u32, _: &std::panic::Location) {
    assert_eq!(kind, 0);
    COUNT.set(COUNT.get() + 1)
}
unsafe fn payout(meta: &[u64; 108], token: usize, amount: u64) -> Recipient {
    assert_eq!(token, 5);
    assert_eq!(meta[2], amount);
    Recipient {
        present: meta[0] as u32,
        pad: 0,
        id: [2; 20],
        amount: meta[1],
    }
}
mod maps {
    use super::*;
    // Address round trips are confined to this fixture and the same allocation.
    fn slot(p: *mut u64) -> Slot {
        [p.expose_provenance(), 0, 0, 0, 0, 0].map(|v| v as u64)
    }
    pub unsafe fn lookup(users: &mut [u64; 56], key: &User) -> Slot {
        assert!(key[0] < 3);
        slot(users.as_mut_ptr().add(key[0] as usize * 3))
    }
    pub unsafe fn default_user(s: Slot) -> *mut u64 {
        std::ptr::with_exposed_provenance_mut(s[0] as usize)
    }
    pub unsafe fn token_entry(map: *mut u64, token: usize) -> Slot {
        assert_eq!(token, 5);
        slot(map)
    }
    pub unsafe fn default_balance(s: Slot) -> *mut Balance {
        default_user(s).cast()
    }
    pub unsafe fn pool_entry(map: &mut [u64; 12], token: usize) -> Slot {
        assert_eq!(token, 5);
        slot(map.as_mut_ptr())
    }
    pub unsafe fn default_pool(s: Slot) -> *mut u64 {
        default_user(s)
    }
}
fn state(total: u64, hold: u64, rest: u64) -> Ledger {
    COUNT.set(0);
    let mut l = Ledger {
        header: [0; 2],
        meta: [0; 108],
        users: [0; 56],
        pool: [0; 12],
        tracker: super::Tracker::new(),
    };
    l.users[0] = total;
    l.users[1] = hold;
    l.users[2] = 300;
    l.meta[2] = rest;
    l
}
fn run(mut l: Ledger, requested: u64, tag: bool, part: i64, other: i64) -> Ledger {
    unsafe {
        split(
            &mut l,
            &[0; 20],
            5,
            requested,
            &Share { tag, id: [1; 20] },
            &Fee { part, other },
        )
    }
    assert_eq!(l.users[2], 300);
    l
}
#[test]
fn layout() {
    use std::mem::offset_of;
    assert_eq!(
        [
            offset_of!(Ledger, meta),
            offset_of!(Ledger, users),
            offset_of!(Ledger, pool),
            offset_of!(Ledger, tracker)
        ],
        [16, 0x370, 0x530, 0x590]
    );
    assert_eq!(
        (offset_of!(Recipient, id), offset_of!(Recipient, amount)),
        (8, 32)
    );
    assert_eq!(offset_of!(Share, id), 1);
}
#[test]
fn limits() {
    let m = u64::MAX;
    for (total, hold, req, paid, count) in [
        (10, 4, 5, 5, 0),
        (10, 4, 6, 6, 0),
        (10, 4, 7, 6, 0),
        (m, m - 2, 10, 2, 0),
        (m, 0, m, m, 0),
        (0, 0, 0, 0, 0),
        (4, 5, 1, 0, 1),
    ] {
        let l = run(state(total, hold, paid), req, false, 1, 0);
        assert_eq!(
            (l.users[0], l.users[1], l.pool[0], COUNT.get()),
            (total - paid, hold, paid, count)
        );
    }
}
#[test]
fn signed_and_order() {
    for (tag, a, b, first) in [
        (false, 1, 2, 0),
        (true, 0, 1, 0),
        (true, -1, 1, 0),
        (true, i64::MIN, 0, 0),
        (true, 3, -1, 0),
        (true, 3, 0, 3),
        (true, i64::MAX, 1, 7),
    ] {
        let mut l = state(10, 2, 7 - first);
        l.meta[0] = 1;
        l.meta[1] = if first == 7 { 0 } else { 2 };
        let l = run(l, 7, tag, a, b);
        assert_eq!(
            (l.users[0], l.users[1], l.users[3], l.users[6], l.pool[0]),
            (3, 2, first, l.meta[1], 7 - first - l.meta[1])
        );
        assert_eq!(
            l.tracker.get(&[1; 20]).is_some_and(|s| s.contains(&5)),
            first != 0
        );
        assert!(l.tracker.get(&[2; 20]).unwrap().contains(&5));
        assert_eq!(COUNT.get(), 0);
    }
}
#[test]
fn saturation() {
    let mut l = state(10, 0, 6);
    l.meta[0] = 1;
    l.meta[1] = 8;
    l.users[3] = u64::MAX;
    l.users[6] = u64::MAX;
    let l = run(l, 10, true, 4, 0);
    assert_eq!(
        (l.users[3], l.users[6], l.pool[0], COUNT.get()),
        (u64::MAX, u64::MAX, 0, 3)
    );
    let mut l = state(1, 0, 1);
    l.pool[0] = u64::MAX;
    let l = run(l, 1, false, 0, 0);
    assert_eq!((l.pool[0], COUNT.get()), (u64::MAX, 1));
}
