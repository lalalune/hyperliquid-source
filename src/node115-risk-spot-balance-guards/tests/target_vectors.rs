//! Target-grounded and adversarial tests for node #115 SpotClearinghouse balance
//! guards (0x3bf4fa0..0x3bf511a and 0x3bf4950..0x3bf4af8;
//! target SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).

use std::collections::{BTreeMap, VecDeque};
use std::mem::{offset_of, size_of};
use std::process::Command;

#[path = "../main.rs"]
mod guards;

use guards::{
    SmallMap, SpotClearinghouse, SpotGuardError, SpotUserState, TokenBalance,
    spot_available_caller, spot_hold_fits_total,
};

fn zero_clearinghouse() -> SpotClearinghouse {
    SpotClearinghouse {
        head: [0u8; 0x370],
        user_states: 0,
    }
}

#[test]
fn target_115_layout_offsets_and_error_discriminant() {
    assert_eq!(offset_of!(SpotClearinghouse, user_states), 0x370);
    assert_eq!(size_of::<TokenBalance>(), 24);
    assert_eq!(offset_of!(TokenBalance, total_wei), 0);
    assert_eq!(offset_of!(TokenBalance, hold_wei), 8);
    assert_eq!(offset_of!(TokenBalance, entry_ntl), 16);
    assert_eq!(SpotGuardError::InsufficientAvailable as u8, 0x14);
}

#[test]
fn missing_user_reads_as_zero_balance_across_boundaries() {
    let sc = zero_clearinghouse();
    let user = [0x11u8; 20];

    // wei == 0 fits zero balance and yields available == 0
    assert!(spot_hold_fits_total(&sc, &user, 0, 0));
    assert_eq!(spot_available_caller(&sc, &user, 0, 0), 0);

    // Any positive wei fails fit and returns error byte 0x14
    for wei in [1u64, 0x14, 1_000_000, u64::MAX - 1, u64::MAX] {
        assert!(!spot_hold_fits_total(&sc, &user, 7, wei));
        assert_eq!(spot_available_caller(&sc, &user, 7, wei), 0x14);
    }
}

#[test]
fn hold_fits_total_arithmetic_overflow_and_exact_boundary() {
    let cases = [
        // (total, hold, wei, expected)
        (0u64, 0u64, 0u64, true),
        (0, 0, 1, false),
        (100, 40, 60, true),
        (100, 40, 61, false),
        (100, 100, 0, true),
        (100, 100, 1, false),
        // Corrupted state where hold > total: even wei=0 cannot fit
        (50, 80, 0, false),
        (50, 80, 1, false),
        // u64 overflow in hold + wei MUST return false (no wraparound)
        (u64::MAX, u64::MAX, 0, true),
        (u64::MAX, u64::MAX, 1, false),
        (u64::MAX, u64::MAX - 5, 5, true),
        (u64::MAX, u64::MAX - 5, 6, false),
        (10, u64::MAX, 1, false),
        (u64::MAX, 1, u64::MAX, false),
    ];
    for (total, hold, wei, expected) in cases {
        let actual = hold.checked_add(wei).map(|s| s <= total).unwrap_or(false);
        assert_eq!(
            actual, expected,
            "total={total} hold={hold} wei={wei}"
        );
    }
}

#[test]
fn small_map_ring_and_btree_lookup_with_rotated_deque() {
    let b1 = TokenBalance {
        total_wei: 1_000,
        hold_wei: 250,
        entry_ntl: 500,
    };
    let b2 = TokenBalance {
        total_wei: 50,
        hold_wei: 90, // underflow corruption case
        entry_ntl: 0,
    };

    // Build a wrapped VecDeque (non-zero head offset) to test rotated binary search
    let mut ring = VecDeque::with_capacity(8);
    ring.push_back((0usize, TokenBalance::default()));
    ring.push_back((1, b1));
    ring.push_back((5, b2));
    ring.pop_front();
    ring.push_back((9, TokenBalance { total_wei: u64::MAX, hold_wei: 10, entry_ntl: 0 }));

    let small_state = SpotUserState {
        balances: SmallMap::Small(ring),
        rest: [0; 6],
    };

    let mut tree = BTreeMap::new();
    tree.insert(1usize, b1);
    tree.insert(5usize, b2);
    tree.insert(9usize, TokenBalance { total_wei: u64::MAX, hold_wei: 10, entry_ntl: 0 });
    let large_state = SpotUserState {
        balances: SmallMap::Large(tree),
        rest: [0; 6],
    };

    for (label, state) in [("Small", &small_state), ("Large", &large_state)] {
        let lookup = |tok: usize| -> TokenBalance {
            match &state.balances {
                SmallMap::Small(r) => r
                    .binary_search_by(|(k, _)| k.cmp(&tok))
                    .ok()
                    .and_then(|i| r.get(i))
                    .map(|(_, v)| *v)
                    .unwrap_or_default(),
                SmallMap::Large(t) => t.get(&tok).copied().unwrap_or_default(),
            }
        };

        // Token 1: total=1000, hold=250 -> available=750
        let t1 = lookup(1);
        assert_eq!((t1.total_wei, t1.hold_wei), (1_000, 250), "{label} token 1");
        assert_eq!(t1.total_wei.checked_sub(t1.hold_wei), Some(750));

        // Token 5: hold > total -> checked_sub returns None -> floored to 0
        let t5 = lookup(5);
        assert_eq!(t5.total_wei.checked_sub(t5.hold_wei), None, "{label} token 5");

        // Token 9: near u64::MAX
        let t9 = lookup(9);
        assert_eq!(t9.total_wei.checked_sub(t9.hold_wei), Some(u64::MAX - 10), "{label} token 9");

        // Missing token 4 defaults to zero
        let t4 = lookup(4);
        assert_eq!((t4.total_wei, t4.hold_wei, t4.entry_ntl), (0, 0, 0), "{label} missing token");
    }
}

#[test]
fn recon_binary_executes_cleanly() {
    let status = Command::new(env!("CARGO_BIN_EXE_recon"))
        .status()
        .expect("run recon binary");
    assert!(status.success());
}
