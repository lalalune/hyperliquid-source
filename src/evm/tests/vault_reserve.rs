use evm::address_reads::{
    vault_account::AccountRows::*, vault_lockup::SnapshotError,
    vault_reserve::account_with_reserves,
};
use std::collections::{BTreeMap, VecDeque};
fn put(row: &mut [u8], at: usize, v: u64) {
    row[at..at + 8].copy_from_slice(&v.to_le_bytes());
}
#[test]
fn reserve_left_edge_and_position_root() {
    let mut root = [0; 0x800];
    put(&mut root, 0x798, 7);
    root[0x7f2] = 1;
    put(&mut root, 0x7f8, 2);
    let mut leaf = [0; 0x7f4];
    leaf[0x7f2] = 1;
    put(&mut leaf, 0x78, 199_999_999_999_999);
    let mut pos = [0; 0x1c4];
    pos[0x1c2] = 1;
    put(&mut pos, 0x18, 100);
    let p = BTreeMap::from([(1, &pos[..])]);
    let r = BTreeMap::from([(1, &root[..]), (2, &leaf[..])]);
    let b = VecDeque::new();
    let positions = Tree {
        root: 1,
        height: 0,
        nodes: &p,
    };
    let reserves = Tree {
        root: 1,
        height: 1,
        nodes: &r,
    };
    assert_eq!(
        account_with_reserves(-3, &Deque(&b), &positions, &reserves),
        Ok(-2)
    );
    let broken = Tree {
        root: 1,
        height: 1,
        nodes: &BTreeMap::from([(1, &root[..0x7ff])]),
    };
    assert_eq!(
        account_with_reserves(-3, &Deque(&b), &positions, &broken),
        Err(SnapshotError::InvalidNode(1))
    );
    assert_eq!(
        account_with_reserves(-3, &Deque(&b), &Deque(&VecDeque::new()), &broken),
        Ok(-3)
    );
}
#[test]
fn deque_thresholds() {
    let mut b = [0; 32];
    put(&mut b, 8, 99);
    for (index, amount, want) in [
        (0, 1, 0),
        (99_999_999_999_999, 1, 0),
        (100_000_000_000_000, 1, 1),
        (u64::MAX, u64::MAX, 0),
        (100_000_000_000_000, u64::MAX, 184467440737095516),
    ] {
        let mut r = [0; 184];
        put(&mut r, 0x80, index);
        let mut p = [0; 40];
        put(&mut p, 32, amount);
        assert_eq!(
            account_with_reserves(
                0,
                &Deque(&VecDeque::from([b])),
                &Deque(&VecDeque::from([p])),
                &Deque(&VecDeque::from([r]))
            ),
            Ok(want)
        );
    }
}
