// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]
#[path = "../src/main.rs"]
mod caller;
use caller::{Order, Status, spot_try_hold};
use ext::{
    Account, Balance, SpotClearinghouse, SpotMeta,
    spot_meta::{SpotInfo, TokenInfo},
};

fn fixture(quote: usize) -> SpotClearinghouse {
    let token = || TokenInfo {
        pad00: [0; 6],
        name: String::new(),
        sz_decimals: 3,
        wei_decimals: 5,
        pad4a: [0; 0x158 - 0x4a],
    };
    let meta = SpotMeta {
        spot_infos: vec![SpotInfo {
            tokens: [1, quote],
            rest: [0; 2],
        }],
        token_infos: vec![token(), token()],
        pad30: [0; 3],
        outcomes: [0; 9],
        pad90: [0; 0x308 - 0x90],
    };
    SpotClearinghouse {
        head: [0; 16],
        meta,
        opaque: [0; 0x58],
        users: Default::default(),
    }
}

// Use offsets, since the old ABI fixture's side and quantity labels are misleading.
fn attempt(sc: &mut SpotClearinghouse, flag: bool, word0: u64, word16: u64) -> bool {
    let order = Order {
        is_buy: flag,
        px: word0,
        sz: word16,
        user: [7; 20],
        oid: 0,
    };
    match spot_try_hold(sc, 0, &order) {
        Status::U28 => true,
        Status::U19 => false,
        _ => panic!("unexpected hold status"),
    }
}

#[test]
fn token_validation_precedes_zero_and_user_lookup() {
    let mut sc = fixture(0);
    assert!(attempt(&mut sc, false, 0, 9));
    assert!(!attempt(&mut sc, false, 1, 9));
    assert!(sc.users.is_empty());
    assert!(!attempt(&mut fixture(2), false, 0, 9));
}

#[test]
fn side_selects_token_and_amount_at_exact_cap() {
    let mut sc = fixture(0);
    let mut account = Account::default();
    for (key, total) in [(0, 16), (1, 201)] {
        account.balances.insert(
            key,
            Balance {
                total,
                held: 1,
                other: 42,
            },
        );
    }
    sc.users.insert([7; 20], account);
    assert!(attempt(&mut sc, false, 3, 5));
    assert!(attempt(&mut sc, true, 2, u64::MAX));
    assert!(!attempt(&mut sc, false, 1, 1));
    let map = &sc.account(&[7; 20]).unwrap().balances;
    assert_eq!(map.get(&0).unwrap().held, 16);
    assert_eq!(map.get(&1).unwrap().held, 201);
    assert_eq!(map.get(&1).unwrap().other, 42);
}

#[test]
fn overflow_skips_entry_but_insufficient_funds_materializes_default() {
    let mut sc = fixture(0);
    sc.users.insert([7; 20], Account::default());
    assert!(!attempt(&mut sc, true, u64::MAX / 100 + 1, 1));
    assert!(!attempt(&mut sc, false, u64::MAX, 2));
    assert!(sc.users[&[7; 20]].balances.is_empty());
    assert!(!attempt(&mut sc, false, 1, 1));
    let row = sc.users[&[7; 20]].balances.get_mut(&0).unwrap();
    assert_eq!((row.total, row.held), (0, 0));
    row.total = u64::MAX;
    assert!(attempt(&mut sc, false, u64::MAX, 1));
    assert!(!attempt(&mut sc, false, 1, 1));
    assert_eq!(sc.users[&[7; 20]].balances.get(&0).unwrap().held, u64::MAX);
}
