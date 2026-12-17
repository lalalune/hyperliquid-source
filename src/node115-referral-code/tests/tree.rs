use node115_referral_code::{volume::*, *};

fn put(data: &mut [u8], offset: usize, value: u64) {
    data[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

fn header(root: u64, height: u64, count: u64) -> [u8; 192] {
    let mut user = [0; 192];
    for (i, x) in [1 << 63, root, height, count].into_iter().enumerate() {
        put(&mut user, 160 + i * 8, x);
    }
    user
}

fn node(parent: u64, edge: u16, values: &[u64], children: &[u64]) -> Vec<u8> {
    let mut block = vec![255; 0x278 + children.len() * 8];
    for (i, &x) in values.iter().enumerate() {
        put(&mut block, i * 48, x);
    }
    put(&mut block, 0x210, parent);
    block[0x270..0x272].copy_from_slice(&edge.to_le_bytes());
    block[0x272..0x274].copy_from_slice(&(values.len() as u16).to_le_bytes());
    for (i, &child) in children.iter().enumerate() {
        put(&mut block, 0x278 + 8 * i, child);
    }
    block
}

#[test]
fn separator_decides_registration() {
    let left = node(1, 0, &[0, 0, 0, 0, 499999], &[]);
    let right = node(1, 1, &[500000, 0, 0, 0, 0], &[]);
    let row = header(1, 1, 11);
    for separator in [0, 1, u64::MAX] {
        let root = node(0, 0, &[separator], &[2, 3]);
        let memory = Allocations::from([(1, &root[..]), (2, &left[..]), (3, &right[..])]);
        let mut state = State::default();
        let user = [3; 20];
        assert_eq!(total(&row, &memory), Ok(separator.saturating_add(999999)));
        let reply = register_snapshot(&mut state, user, "X", |_| Some(&row), &memory).unwrap();
        if separator == 0 {
            assert_eq!(reply.error, Some(0xa9));
            assert_eq!(state, State::default());
        } else {
            assert_eq!(reply.tag, 14);
            assert_eq!(state.codes["X"], user);
            assert_eq!(state.referrers[&user].code, "X");
        }
    }
}

#[test]
fn empty_and_invalid_snapshots() {
    let empty = Allocations::new();
    assert_eq!(total(&header(0, 9, 9), &empty), Ok(0));
    assert_eq!(total(&header(1, 0, 0), &empty), Ok(0));
    let root = node(0, 0, &[1_000_000], &[2, 3]);
    let left = node(1, 0, &[1; 5], &[]);
    let right = node(1, 1, &[1; 5], &[]);
    let row = header(1, 1, 11);
    for invalid in [
        node(1, 0, &[1; 5], &[]),
        node(2, 1, &[1; 5], &[]),
        right[..0x273].to_vec(),
    ] {
        let memory = Allocations::from([(1, &root[..]), (2, &left[..]), (3, &invalid[..])]);
        let mut state = State::default();
        assert!(register_snapshot(&mut state, [3; 20], "X", |_| Some(&row), &memory).is_err());
        assert_eq!(state, State::default());
    }
    let memory = Allocations::from([(1, &root[..]), (2, &left[..]), (3, &right[..])]);
    for invalid in [header(1, 1, 10), header(1, 1, 12), header(1, 64, 11)] {
        assert_eq!(total(&invalid, &memory), Err(SnapshotError::InvalidLayout));
    }
}
