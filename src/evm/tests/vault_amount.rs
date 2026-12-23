use evm::address_reads::{
    execute_vault_precompile,
    vault_amount::follower_equity,
    vault_lockup::{lockup_until, SnapshotError, Users},
};
use evm::ReadPrecompileOutput;
use std::collections::{BTreeMap, VecDeque};

fn entry(share: f64) -> [u8; 72] {
    let mut r = [0; 72];
    r[..20].fill(9);
    r[24..32].copy_from_slice(&share.to_le_bytes());
    r[60..64].copy_from_slice(&0xf6401ai32.to_le_bytes());
    r
}
fn node(key: u8) -> [u8; 0xf8] {
    let mut n = [0; 0xf8];
    n[8..28].fill(key);
    n[0xe6] = 1;
    n
}
fn payload() -> [u8; 184] {
    let mut p = [0; 184];
    p[0] = 2;
    p[8] = 1;
    p[16] = 1;
    p[24] = 3;
    p[140..160].fill(7);
    p
}
#[test]
fn in_order_saturation_and_both_output_words() {
    let mut root = node(3);
    root[0xe8] = 2;
    root[0xf0] = 3;
    let l = node(1);
    let r = node(5);
    let nodes = BTreeMap::from([(1, &root[..]), (2, &l[..]), (3, &r[..])]);
    let rows = VecDeque::from([entry(0.5)]);
    let users = Users::Deque(&rows);
    let mut input = [0; 64];
    input[12..32].fill(9);
    let mut calls = vec![];
    let out = execute_vault_precompile(
        &input,
        u64::MAX,
        |_| Some(payload()),
        |p, k| {
            follower_equity(p, &users, k, &nodes, |a| {
                calls.push(*a);
                match a[0] {
                    7 => i64::MAX,
                    1 => 99,
                    3 => -i64::MAX,
                    5 => 15,
                    _ => panic!(),
                }
            })
            .unwrap()
        },
        |p, k| lockup_until(p, &users, k).unwrap(),
        |_, _| panic!(),
    );
    assert_eq!(calls, [[7; 20], [1; 20], [3; 20], [5; 20]]);
    let ReadPrecompileOutput::Ok { bytes, .. } = out else {
        panic!()
    };
    let mut expected = [0; 64];
    expected[31] = 7;
    assert_eq!(&bytes[..], &expected);
}
#[test]
fn storage_controls_and_short_circuits() {
    let mut p = payload();
    let rows = VecDeque::from([entry(1.)]);
    let users = Users::Deque(&rows);
    let empty = BTreeMap::new();
    assert_eq!(
        follower_equity(&p, &users, &[8; 20], &empty, |_| panic!()),
        Ok(0)
    );
    assert_eq!(
        follower_equity(&p, &users, &[9; 20], &empty, |_| 1),
        Err(SnapshotError::InvalidNode(1))
    );
    let mut root = node(3);
    root[0xe8] = 1;
    for n in [&root[..], &root[..0xe8], &root[..0xe7]] {
        assert!(follower_equity(&p, &users, &[9; 20], &BTreeMap::from([(1, n)]), |_| 1).is_err());
    }
    for i in [0, 8, 24] {
        let mut q = p;
        q[i] = 0;
        assert_eq!(follower_equity(&q, &users, &[9; 20], &empty, |_| 4), Ok(4));
    }
    p[0] = 1;
    p[87] = 128;
    p[88] = 4;
    let mut leaf = [0; 0x2f8];
    leaf[0x2f6] = 1;
    leaf[0x218..0x22c].fill(9);
    leaf[..8].copy_from_slice(&(-0.25f64).to_le_bytes());
    let tree = BTreeMap::from([(4, &leaf[..])]);
    assert_eq!(
        follower_equity(&p, &Users::Tree(&tree), &[9; 20], &empty, |_| -11),
        Ok(2)
    );
}
