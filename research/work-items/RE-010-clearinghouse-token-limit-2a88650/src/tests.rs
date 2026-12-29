use super::*;
use std::cell::{Cell, RefCell};
use std::panic::catch_unwind;

const KEY: Address = [0x43; 20];
const TOKEN: u64 = 19;
const BASE: Mode = Mode(true, [0; 7]);
const SPOT: Mode = Mode(false, [0; 7]);

#[derive(Debug, PartialEq)]
enum Event {
    Missing,
    Available(u64, Address, u8, u8),
    Report(u8, u32),
    Allocate(usize),
    AllocationFailed(usize, usize),
    Failure(u16, String, usize),
}

thread_local! {
    static EVENTS: RefCell<Vec<Event>> = const { RefCell::new(Vec::new()) };
    static QUOTE: Cell<i64> = const { Cell::new(500) };
    static INVALID_INDEX: Cell<bool> = const { Cell::new(false) };
    static FAIL_ALLOC: Cell<bool> = const { Cell::new(false) };
}

fn record(event: Event) {
    EVENTS.with_borrow_mut(|v| v.push(event));
}
fn events() -> Vec<Event> {
    EVENTS.take()
}
pub(super) fn bad_index() -> bool {
    INVALID_INDEX.get()
}
pub(super) fn record_missing(error: &Error) {
    assert!(matches!(error, Error::Missing));
    record(Event::Missing);
}
pub(super) fn record_failure(error: &Failure) {
    record(Event::Failure(
        error.tag,
        error.message.to_string(),
        error.message.capacity(),
    ));
}
pub(super) unsafe fn available(h: &House, key: &Address, mode: u8, flag: u8) -> i64 {
    record(Event::Available(h.token, *key, mode, flag));
    QUOTE.get()
}
pub(super) unsafe fn report(mode: u8, site: &'static Location<'static>) {
    assert!(site.file().ends_with("main.rs"));
    record(Event::Report(mode, site.line()));
}
pub(super) unsafe fn allocate(size: usize) -> *mut u8 {
    record(Event::Allocate(size));
    if FAIL_ALLOC.get() {
        return std::ptr::null_mut();
    }
    let layout = std::alloc::Layout::array::<u8>(size).unwrap();
    unsafe { std::alloc::alloc(layout) }
}
pub(super) unsafe fn allocation_failed(align: usize, size: usize) -> ! {
    record(Event::AllocationFailed(align, size));
    panic!("fixture allocation failure")
}

fn house(token: u64) -> House {
    House {
        data: [0; 11],
        token,
        pad: [0; 99],
        cap_marker: i64::MIN,
        pad2: [0; 33],
        total: u64::MAX,
        pad3: [0; 3],
        used: 0,
        pad4: [0; 89],
        flag: 7,
        tail: [0; 6],
    }
}

fn exchange(map: Map) -> Exchange {
    let entry = Entry {
        account: Account {
            balances: map,
            pad: [0; 6],
        },
        reserved: 0,
        key: KEY,
    };
    let mut indexed = house(TOKEN);
    indexed.flag = 99;
    Exchange {
        pad: [0; 126],
        ledger: Ledger {
            entries: vec![entry],
            reserved: [0; 485],
        },
        houses: vec![house(0), indexed],
    }
}

fn fixture() -> Exchange {
    exchange(Map::Small(VecDeque::from([(
        TOKEN,
        Balance(10599, 500, 77),
    )])))
}

#[test]
fn base_uses_house_zero_and_clamps_signed_quote() {
    let ex = fixture();
    for (quote, expected) in [
        (i64::MIN, 0),
        (-1, 0),
        (0, 0),
        (1, 1),
        (i64::MAX, i64::MAX as u64),
    ] {
        QUOTE.set(quote);
        assert_eq!(resolve(&ex, &KEY, 0, BASE, 1), expected);
        use Event::*;
        assert_eq!(
            events(),
            [Missing, Missing, Missing, Available(0, KEY, 4, 7)]
        );
    }
}

#[test]
fn mismatch_disposes_owned_message_without_quote() {
    let ex = fixture();
    assert_eq!(resolve(&ex, &KEY, TOKEN, BASE, 1), 0);
    use Event::*;
    assert_eq!(
        events(),
        [
            Missing,
            Missing,
            Allocate(14),
            Failure(0x17d, "token mismatch".into(), 14)
        ]
    );
}

#[test]
fn null_allocator_uses_alignment_one_and_length_fourteen() {
    let ex = fixture();
    FAIL_ALLOC.set(true);
    assert!(catch_unwind(|| resolve(&ex, &KEY, TOKEN, BASE, 1)).is_err());
    use Event::*;
    assert_eq!(
        events(),
        [Missing, Missing, Allocate(14), AllocationFailed(1, 14)]
    );
}

#[test]
fn signed_cap_applies_to_both_branches_after_scaling() {
    let mut ex = fixture();
    ex.houses[1].cap_marker = 0;
    ex.houses[1].total = 75;
    for (used, cap) in [
        (76, 0),
        (75, 0),
        (1, 74),
        (-25, 100),
        (-100, 175),
        (-500, 575),
    ] {
        ex.houses[1].used = used;
        assert_eq!(resolve(&ex, &KEY, TOKEN, SPOT, 1), cap.min(100));
        assert_eq!(resolve(&ex, &KEY, 0, BASE, 1), cap.min(500));
    }
    assert!(!events().iter().any(|e| matches!(e, Event::Report(..))));
}

#[test]
fn signed_overflow_saturates_and_wei_underflow_reports_separately() {
    let mut ex = exchange(Map::Small(VecDeque::from([(TOKEN, Balance(2, 3, 0))])));
    ex.houses[1].cap_marker = i64::MIN + 1;
    ex.houses[1].total = i64::MAX as u64;
    ex.houses[1].used = -1;
    QUOTE.set(i64::MAX);
    assert_eq!(resolve(&ex, &KEY, 0, BASE, 1), i64::MAX as u64);
    assert!(matches!(
        events().as_slice(),
        [
            Event::Missing,
            Event::Report(0, _),
            Event::Missing,
            Event::Missing,
            Event::Available(..)
        ]
    ));
    assert_eq!(resolve(&ex, &KEY, TOKEN, SPOT, 1), 0);
    assert!(
        matches!(events().as_slice(),[Event::Missing,Event::Report(0,a),Event::Report(0,b)] if a!=b)
    );
}

#[test]
fn sentinel_bypasses_invalid_signed_total() {
    let mut ex = fixture();
    assert_eq!(resolve(&ex, &KEY, TOKEN, SPOT, 1), 100);
    assert_eq!(events(), [Event::Missing]);
    ex.houses[1].cap_marker = 1;
    ex.houses[1].total = 1 << 63;
    assert!(catch_unwind(|| resolve(&ex, &KEY, 0, BASE, 1)).is_err());
    assert_eq!(events(), [Event::Missing]);
}

#[test]
fn bounds_unwind_drops_missing_once() {
    let mut ex = fixture();
    assert!(catch_unwind(|| resolve(&ex, &KEY, 0, BASE, 2)).is_err());
    assert_eq!(events(), [Event::Missing]);
    ex.houses.clear();
    assert!(catch_unwind(|| resolve(&ex, &KEY, TOKEN, SPOT, 0)).is_err());
    assert_eq!(events(), [Event::Missing]);
}

#[test]
fn wrapped_deque_hits_both_slices_and_rejects_invalid_search_index() {
    let mut rows = VecDeque::with_capacity(8);
    for n in 0..8 {
        rows.push_back((n, Balance(n * 100 + 99, 0, 0)));
    }
    for _ in 0..5 {
        rows.pop_front();
    }
    for n in 8..13 {
        rows.push_back((n, Balance(n * 100 + 99, 0, 0)));
    }
    assert!(!rows.as_slices().1.is_empty());
    let ex = exchange(Map::Small(rows));
    for n in 5..13 {
        assert_eq!(resolve(&ex, &KEY, n, SPOT, 1), n);
    }
    assert_eq!(resolve(&ex, &KEY, 13, SPOT, 1), 0);
    INVALID_INDEX.set(true);
    assert_eq!(resolve(&ex, &KEY, 5, SPOT, 1), 0);
}

#[test]
fn tree_descent_and_unsigned_division_boundaries() {
    let mut tree: BTreeMap<_, _> = (1..=256)
        .map(|n| (n, Balance(n * 100 + 97, 98, 0)))
        .collect();
    tree.insert(u64::MAX, Balance(u64::MAX, 0, 1));
    let ex = exchange(Map::Tree(tree));
    for n in 1..=256 {
        assert_eq!(resolve(&ex, &KEY, n, SPOT, 1), n - 1);
    }
    assert_eq!(resolve(&ex, &KEY, u64::MAX, SPOT, 1), u64::MAX / 100);
    assert_eq!(resolve(&ex, &KEY, 257, SPOT, 1), 0);
}

#[test]
fn empty_tree_and_missing_account_default_to_zero() {
    let empty = exchange(Map::Tree(BTreeMap::new()));
    assert_eq!(resolve(&empty, &KEY, TOKEN, SPOT, 1), 0);
    let ex = fixture();
    let mut other = KEY;
    other[19] ^= 1;
    assert_eq!(resolve(&ex, &other, TOKEN, SPOT, 1), 0);
    assert_eq!(events(), [Event::Missing, Event::Missing]);
}
