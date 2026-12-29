use super::*;
use std::cell::Cell;
use std::panic::catch_unwind;
use Request::*;

const KEY: Address = [17; 20];
thread_local! {
    static DROPS: Cell<(usize,usize)> = const { Cell::new((0,0)) };
    static BAD_INDEX: Cell<bool> = const { Cell::new(false) };
    static CALLS: Cell<usize> = const { Cell::new(0) };
}
pub(super) fn record_drop(error: &Error) {
    if matches!(error, Error::Missing) {
        let (all, panics) = DROPS.get();
        DROPS.set((all + 1, panics + usize::from(std::thread::panicking())));
    }
}
pub(super) unsafe fn automatic(h: &House, key: Address, mode: u8) -> i64 {
    assert_eq!((key, mode), (KEY, 2));
    CALLS.set(CALLS.get() + 1);
    h.data[0] as i64
}
pub(super) unsafe fn available(h: &House, key: &Address) -> u64 {
    assert_eq!(*key, KEY);
    CALLS.set(CALLS.get() + 1);
    h.data[1]
}
pub(super) unsafe fn allowed(ledger: &[u64; 598], key: &Address, asset: u64, amount: u64) -> bool {
    assert_eq!(*key, KEY);
    CALLS.set(CALLS.get() + 1);
    ledger[0] == asset && ledger[1] >= amount
}

fn account(enabled: bool) -> Account {
    Account {
        data: [0; 22],
        tail: [0; 7],
        enabled,
    }
}
fn exchange(asset: u64) -> Exchange {
    let mut ex = Exchange {
        data: [0; 16],
        ledger: [0; 598],
        more: [0; 72],
        accounts: Map::Small(Rows::new()),
        houses: vec![House {
            data: [0; 11],
            asset,
            tail: [0; 150],
        }],
    };
    ex.ledger[0] = asset;
    CALLS.set(0);
    DROPS.set((0, 0));
    ex
}

#[test]
fn auto_preserves_signed_quantity_and_scales_only_positive() {
    let mut ex = exchange(91);
    ex.accounts = Map::Tree(BTreeMap::new());
    for (qty, expected) in [(i64::MIN, 0), (-1, 0), (0, 0), (27, 2700)] {
        ex.houses[0].data[0] = qty as u64;
        assert_eq!(resolve(&ex, 0, KEY, Auto).unwrap(), (91, expected, qty));
    }
    assert_eq!(CALLS.get(), 4);
    assert_eq!(DROPS.get(), (4, 0));
}

#[test]
fn debit_passes_scaled_amount_to_ledger() {
    let mut ex = exchange(7);
    ex.ledger[1] = 300;
    assert_eq!(resolve(&ex, 0, KEY, Debit(3)).unwrap(), (7, 300, 3));
    assert!(matches!(
        resolve(&ex, 0, KEY, Debit(4)),
        Err(Error::Invalid)
    ));
    assert_eq!(resolve(&ex, 0, KEY, Debit(0)).unwrap(), (7, 0, 0));
    assert_eq!(CALLS.get(), 3);
}

#[test]
fn credit_compares_unscaled_unsigned_limit() {
    let mut ex = exchange(0);
    ex.houses[0].data[1] = 5;
    assert!(matches!(
        resolve(&ex, 0, KEY, Credit(6)),
        Err(Error::Insufficient)
    ));
    assert_eq!(resolve(&ex, 0, KEY, Credit(5)).unwrap(), (0, 500, 5));
    ex.houses[0].data[1] = u64::MAX;
    assert_eq!(resolve(&ex, 0, KEY, Credit(9)).unwrap(), (0, 900, 9));
}

#[test]
fn multiplication_boundary_precedes_both_checks() {
    let mut ex = exchange(0);
    let max = u64::MAX / 100;
    ex.ledger[1] = u64::MAX;
    assert_eq!(
        resolve(&ex, 0, KEY, Debit(max)).unwrap(),
        (0, max * 100, max as i64)
    );
    for req in [Debit(max + 1), Credit(i64::MAX as u64)] {
        assert!(matches!(resolve(&ex, 0, KEY, req), Err(Error::Invalid)));
    }
    assert_eq!(CALLS.get(), 1);
    ex.houses[0].data[0] = max + 1;
    assert!(matches!(resolve(&ex, 0, KEY, Auto), Err(Error::Invalid)));
}

#[test]
fn wrapped_rows_hit_miss_and_flag() {
    let mut ex = exchange(0);
    let mut rows = Rows::with_capacity(2);
    rows.push_back(([1; 20], account(false)));
    rows.push_back(([2; 20], account(false)));
    rows.pop_front();
    rows.push_back((KEY, account(false)));
    assert!(!rows.as_slices().1.is_empty());
    ex.accounts = Map::Small(rows);
    assert!(matches!(resolve(&ex, 0, KEY, Auto), Err(Error::Restricted)));
    if let Map::Small(rows) = &mut ex.accounts {
        rows[1].0 = [18; 20];
    }
    assert_eq!(resolve(&ex, 0, KEY, Auto).unwrap(), (0, 0, 0));
    if let Map::Small(rows) = &mut ex.accounts {
        rows[1].0 = KEY;
        rows[1].1.enabled = true;
    }
    assert_eq!(resolve(&ex, 0, KEY, Auto).unwrap(), (0, 0, 0));
}

#[test]
fn multilevel_tree_restriction_precedes_conversion() {
    let mut ex = exchange(1);
    ex.accounts = Map::Tree((0..100).map(|i| ([i; 20], account(i == 17))).collect());
    assert!(matches!(
        resolve(&ex, 0, KEY, Debit(u64::MAX)),
        Err(Error::Restricted)
    ));
    assert!(matches!(
        resolve(&ex, 0, [0; 20], Auto),
        Err(Error::Restricted)
    ));
    if let Map::Tree(tree) = &mut ex.accounts {
        tree.remove(&KEY);
    }
    assert_eq!(resolve(&ex, 0, KEY, Auto).unwrap(), (1, 0, 0));
    if let Map::Tree(tree) = &mut ex.accounts {
        tree.insert(KEY, account(true));
    }
    ex.houses[0].asset = 0;
    assert!(matches!(
        resolve(&ex, 0, [16; 20], Auto),
        Err(Error::Restricted)
    ));
    assert_eq!(resolve(&ex, 0, KEY, Auto).unwrap(), (0, 0, 0));
}

#[test]
fn bad_index_drops_error_during_unwind() {
    let ex = exchange(1);
    for index in [1, usize::MAX] {
        let panic = catch_unwind(|| resolve(&ex, index, KEY, Auto)).unwrap_err();
        assert!(panic.downcast_ref::<String>().unwrap().contains("Missing"));
    }
    assert_eq!(DROPS.get(), (2, 2));
    assert_eq!(CALLS.get(), 0);
}

#[test]
fn sign_bit_panics_before_external_checks() {
    let ex = exchange(0);
    for req in [Debit(1 << 63), Credit(u64::MAX)] {
        let panic = catch_unwind(|| resolve(&ex, 0, KEY, req)).unwrap_err();
        assert!(panic
            .downcast_ref::<String>()
            .unwrap()
            .contains("TryFromIntError"));
    }
    assert_eq!(CALLS.get(), 0);
    assert_eq!(DROPS.get(), (2, 0));
}

pub(super) fn bad_index() -> bool {
    BAD_INDEX.get()
}

#[test]
fn stale_search_hit_is_a_miss() {
    let mut ex = exchange(4);
    ex.accounts = Map::Small(Rows::from([(KEY, account(false))]));
    BAD_INDEX.set(true);
    let result = resolve(&ex, 0, KEY, Auto);
    BAD_INDEX.set(false);
    assert_eq!(result.unwrap(), (4, 0, 0));
}
