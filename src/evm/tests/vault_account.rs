use evm::address_reads::{
    vault_account::{account_amount, AccountRows::*},
    vault_amount::follower_equity,
    vault_lockup::{SnapshotError, Users},
};
use std::collections::{BTreeMap, VecDeque};
#[test]
fn two_left_edges_and_distinct_offsets() {
    let mut root = [0; 0x178];
    root[8] = 8;
    root[0x16a] = 1;
    root[0x170] = 2;
    let mut leaf = [0; 0x16c];
    leaf[0x16a] = 1;
    leaf[0x48] = 1;
    leaf[0x60..0x68].copy_from_slice(&499u64.to_le_bytes());
    let b = BTreeMap::from([(1, &root[..]), (2, &leaf[..])]);
    let balances = Tree {
        root: 1,
        height: 1,
        nodes: &b,
    };
    let mut r = [0; 0x1d0];
    r[0x168] = 7;
    r[0x1c2] = 1;
    r[0x1c8] = 4;
    let mut l = [0; 0x1c4];
    l[8] = 1;
    l[0x1c2] = 1;
    let p = BTreeMap::from([(3, &r[..]), (4, &l[..])]);
    let positions = Tree {
        root: 3,
        height: 1,
        nodes: &p,
    };
    for (tag, want) in [(0, 1), (1, 0), (2, 1), (255, 0)] {
        assert_eq!(
            account_amount(-4, &balances, &positions, || (tag, 1)),
            Ok(want)
        );
    }
    let bad = BTreeMap::from([(3, &r[..0x1cf])]);
    assert_eq!(
        account_amount(
            0,
            &balances,
            &Tree {
                root: 3,
                height: 1,
                nodes: &bad
            },
            || panic!()
        ),
        Err(SnapshotError::InvalidNode(3))
    );
    assert_eq!(
        account_amount(
            -4,
            &balances,
            &Tree {
                root: 0,
                height: 0,
                nodes: &p
            },
            || panic!()
        ),
        Ok(0)
    );
}
#[test]
fn wrapped_deque_and_callback() {
    let mut row = [0; 32];
    row[8..16].copy_from_slice(&1499u64.to_le_bytes());
    let mut other = [0; 32];
    other[7] = 128;
    let mut b = VecDeque::with_capacity(2);
    b.push_back(other);
    b.push_back(row);
    b.pop_front();
    b.push_back(other);
    assert!(!b.as_slices().1.is_empty());
    let mut k = [0; 40];
    k[7] = 128;
    let positions = VecDeque::from([k]);
    let mut u = [0; 72];
    u[24..32].copy_from_slice(&0.5f64.to_le_bytes());
    let users = VecDeque::from([u]);
    let result = follower_equity(
        &[0; 184],
        &Users::Deque(&users),
        &[0; 20],
        &BTreeMap::new(),
        |_| account_amount(-2, &Deque(&b), &Deque(&positions), || panic!()).unwrap(),
    );
    assert_eq!(result, Ok(6));
    b.pop_front();
    assert_eq!(
        account_amount(-2, &Deque(&b), &Deque(&positions), || panic!()),
        Ok(-2)
    );
}
