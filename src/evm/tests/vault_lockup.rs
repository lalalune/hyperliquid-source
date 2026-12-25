use evm::address_reads::{
    execute_vault_precompile,
    vault_lockup::{lockup_until, SnapshotError, Users},
};
use evm::ReadPrecompileOutput;
use std::collections::{BTreeMap, VecDeque};
const EPOCH: i32 = 0xf6401a;

fn entry(key: u8, date: i32, s: u32, n: u32) -> [u8; 72] {
    let mut r = [0xaa; 72];
    r[..20].fill(key);
    r[60..64].copy_from_slice(&date.to_le_bytes());
    r[64..68].copy_from_slice(&s.to_le_bytes());
    r[68..].copy_from_slice(&n.to_le_bytes());
    r
}
fn payload(delay: f64) -> [u8; 184] {
    let mut p = [0; 184];
    p[120..128].copy_from_slice(&delay.to_le_bytes());
    p
}

#[test]
fn callback_encodes_epoch_rollover_and_saturation() {
    let rows = VecDeque::from([
        entry(1, EPOCH, 86399, 750_000_000),
        entry(2, 0x7fffd6de, 86399, 999_999_999),
    ]);
    for (k, expected) in [
        (0, 0u64),
        (1, 86400250),
        (
            2,
            ((262142i64 - 1970) * 365
                + ((262141 / 4 - 262141 / 100 + 262141 / 400)
                    - (1969 / 4 - 1969 / 100 + 1969 / 400))
                + 365) as u64
                * 86400000
                - 1,
        ),
    ] {
        let mut input = [0; 64];
        input[12..32].fill(k);
        let out = execute_vault_precompile(
            &input,
            u64::MAX,
            |_| Some(payload(0.5)),
            |_, _| 7,
            |p, key| lockup_until(p, &Users::Deque(&rows), key).unwrap(),
            |_, _| panic!(),
        );
        let ReadPrecompileOutput::Ok { bytes, .. } = out else {
            panic!()
        };
        assert_eq!(&bytes[56..], &expected.to_be_bytes());
    }
}

#[test]
fn tree_root_children_and_snapshot_failures() {
    let mut p = payload(1.0);
    p[80..88].copy_from_slice(&i64::MIN.to_le_bytes());
    let mut root = [0; 0x308];
    let mut leaf = [0; 0x2f8];
    for (n, key) in [(&mut root[..], 2), (&mut leaf[..], 4)] {
        n[0x2f6] = 1;
        n[0x218..0x22c].fill(key);
        n[..48].copy_from_slice(&entry(key, EPOCH, key as u32, 123)[24..]);
    }
    root[0x300] = 2;
    let nodes = BTreeMap::from([(1, &root[..]), (2, &leaf[..])]);
    let users = Users::Tree(&nodes);
    assert_eq!(lockup_until(&p, &users, &[2; 20]), Ok((EPOCH, 0, 0)));
    p[88] = 1;
    p[96] = 1;
    for (k, s, n) in [(2, 3, 123), (4, 5, 123), (3, 0, 0), (5, 0, 0)] {
        assert_eq!(lockup_until(&p, &users, &[k; 20]), Ok((EPOCH, s, n)));
    }
    assert_eq!(
        lockup_until(&p, &users, &[1; 20]),
        Err(SnapshotError::InvalidNode(0))
    );
    assert_eq!(
        lockup_until(&p, &Users::Deque(&VecDeque::new()), &[2; 20]),
        Err(SnapshotError::WrongStorage)
    );
    for len in [0, 0x2f7, 0x307] {
        let short = BTreeMap::from([(1, &root[..len])]);
        assert_eq!(
            lockup_until(&p, &Users::Tree(&short), &[4; 20]),
            Err(SnapshotError::InvalidNode(1))
        );
    }
}

#[test]
fn wrapped_user_slots_and_signed_cap() {
    let mut rows = VecDeque::with_capacity(12);
    for i in 0..12 {
        rows.push_back(entry(i, EPOCH, i as u32, 0));
    }
    for i in 12..18 {
        rows.pop_front();
        rows.push_back(entry(i, EPOCH, i as u32, 0));
    }
    assert!(!rows.as_slices().1.is_empty());
    for key in 6..18 {
        let (date, s, n) = lockup_until(&payload(1e14), &Users::Deque(&rows), &[key; 20]).unwrap();
        assert_eq!(
            (date >> 13, (date >> 4) & 511, s, n),
            (2262, 101, 85636 + key as u32, 854775807)
        );
    }
}
