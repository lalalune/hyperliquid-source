use evm::address_reads::{
    vault_account::AccountRows, vault_lockup::SnapshotError, vault_spot::SpotEntry,
    vault_valuation::MarginBook,
};
use std::collections::{BTreeMap, VecDeque};

#[test]
fn spot_selection_precedes_token_zero_and_joint_rounding() {
    let margin = MarginBook {
        accounts: &[],
        prices: &[],
    };
    let mut p = [0; 40];
    p[32] = 201;
    let positions = AccountRows::Deque(&VecDeque::from([p]));
    let mut r = [0; 184];
    r[128..136].copy_from_slice(&100_000_000_000_000u64.to_le_bytes());
    let reserves = AccountRows::Deque(&VecDeque::from([r]));
    let mut b = [0; 32];
    b[8] = 99;
    let balances = VecDeque::from([b]);
    let mut row = [0xaa; 112];
    let key = std::array::from_fn(|i| i as u8);
    row[88..108].copy_from_slice(&key);
    let nodes = BTreeMap::new();
    let rows = [
        SpotEntry {
            row: &[0xff; 112],
            balances: AccountRows::Tree {
                root: 7,
                height: 0,
                nodes: &nodes,
            },
        },
        SpotEntry {
            row: &row,
            balances: AccountRows::Deque(&balances),
        },
    ];
    let amount = |a: &[u8; 20], s: &[SpotEntry<'_>]| margin.with_spot(a, s, &positions, &reserves);
    assert_eq!(amount(&key, &[]), Ok(2));
    assert_eq!(amount(&key, &rows), Ok(3));
    assert_eq!(amount(&key, &rows[1..]), Ok(3));
    assert_eq!(
        amount(&[0xff; 20], &rows),
        Err(SnapshotError::InvalidNode(7))
    );
    for i in 0..20 {
        let mut wrong = key;
        wrong[i] ^= 1;
        assert_eq!(amount(&wrong, &rows), Ok(2));
        assert_eq!(amount(&wrong, &rows[1..]), Ok(2));
    }
}
