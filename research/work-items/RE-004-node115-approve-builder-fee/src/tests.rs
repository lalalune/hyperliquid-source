use super::*;
use std::mem::{align_of, offset_of, size_of};

fn address(n: u64) -> Address {
    let mut bytes = [0; 20];
    bytes[12..].copy_from_slice(&n.to_be_bytes());
    Address(bytes)
}

fn tracker() -> FeeTracker {
    FeeTracker { before: [0; 22], users: Users::default() }
}

fn rows(map: &L1Map<Address, u64>) -> Vec<(Address, u64)> {
    match map {
        L1Map::Small(rows) => rows.iter().copied().collect(),
        L1Map::Large(tree) => tree.iter().map(|(k, v)| (*k, *v)).collect(),
    }
}

#[test]
fn layout() {
    assert_eq!((size_of::<Result<(), Failure>>(), align_of::<Failure>()), (112, 16));
    assert_eq!((size_of::<UserFees>(), offset_of!(UserFees, builders)), (0xe0, 0x80));
    assert_eq!(offset_of!(FeeTracker, users), 0xb0);
    assert_eq!(size_of::<(Address, u64)>(), 0x20);
}

#[test]
fn eleven_builders_is_the_limit() {
    let (mut t, user) = (tracker(), address(1));
    for n in (0..11).rev() {
        assert!(approve_builder_fee(&mut t, &user, &address(n), n + 5).is_ok());
    }
    // At eleven neither a new builder nor a change of fee is accepted.
    for n in [3, 99] {
        assert!(matches!(approve_builder_fee(&mut t, &user, &address(n), 7), Err(Failure::TooManyBuilders)));
    }
    let want: Vec<_> = (0..11).map(|n| (address(n), n + 5)).collect();
    assert_eq!(rows(&t.users[&user].builders), want);
    // A removal frees a place, also when it names an unknown builder first.
    for n in [99, 3] {
        assert!(approve_builder_fee(&mut t, &user, &address(n), 0).is_ok());
    }
    assert!(approve_builder_fee(&mut t, &user, &address(4), 70).is_ok());
    let got = rows(&t.users[&user].builders);
    assert_eq!((got.len(), got[3]), (10, (address(4), 70)));
}

#[test]
fn zero_fee_still_creates_the_user() {
    let (mut t, user) = (tracker(), address(1));
    assert!(approve_builder_fee(&mut t, &user, &address(2), 0).is_ok());
    assert!(rows(&t.users[&user].builders).is_empty());
    assert_eq!(t.users.len(), 1);
}

#[test]
fn a_short_tree_returns_to_rows() {
    let (mut t, user) = (tracker(), address(1));
    let tree = |n| L1Map::Large((0..n).map(|i| (address(i), i + 1)).collect());
    t.users.insert(user, UserFees { builders: tree(32), ..Default::default() });
    // 32 stays a tree and is over the limit; removing one row goes below 32.
    assert!(approve_builder_fee(&mut t, &user, &address(0), 9).is_err());
    assert!(matches!(t.users[&user].builders, L1Map::Large(_)));
    assert!(approve_builder_fee(&mut t, &user, &address(0), 0).is_ok());
    assert!(matches!(t.users[&user].builders, L1Map::Small(_)));
    assert_eq!(rows(&t.users[&user].builders).len(), 31);
    // An insert converts a short tree first.
    t.users.insert(user, UserFees { builders: tree(4), ..Default::default() });
    assert!(approve_builder_fee(&mut t, &user, &address(50), 9).is_ok());
    assert!(matches!(t.users[&user].builders, L1Map::Small(_)));
    assert_eq!(rows(&t.users[&user].builders)[4], (address(50), 9));
}

#[test]
fn the_map_agrees_with_a_btree_map() {
    let (mut map, mut want, mut x) = (L1Map::default(), BTreeMap::new(), 1u64);
    let mut large = 0;
    for step in 0..20_000u64 {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        let key = address(x % 120);
        // Grow and shrink in turn, so that both conversions run.
        let remove = if step / 500 % 2 == 0 { x >> 40 & 7 == 0 } else { x >> 40 & 7 != 0 };
        if remove {
            assert_eq!(map.remove(&key), want.remove(&key));
        } else {
            assert_eq!(map.insert(key, step), want.insert(key, step));
        }
        large += u32::from(matches!(map, L1Map::Large(_)));
        assert_eq!(map.len(), want.len());
    }
    assert_eq!(rows(&map), want.into_iter().collect::<Vec<_>>());
    assert!(large > 100 && large < 19_900);
}
