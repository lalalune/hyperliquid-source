// Compiled only in the test build of the independent deposit model.
use super::*;
use std::collections::VecDeque;

fn key(i: u8) -> User {
    let mut k = [0x42; 20];
    k[19] = i;
    k
}

fn vault(n: u8, tree: bool, weight: f64) -> Vault {
    let entries = (0..n).map(|i| {
        let mut row = FollowerState::new(Time([4, 5, 6]));
        row.a = 123;
        row.b = 456;
        row.share = if i < 2 { weight } else { 0.0 };
        (key(i), row)
    });
    let followers = if tree {
        L1Map::Large(entries.collect())
    } else {
        let mut rows: VecDeque<_> = entries.collect();
        // Split the sorted ring across the end of its allocation.
        if n == 64 {
            rows.rotate_left(17);
            for (i, (k, row)) in rows.iter_mut().enumerate() {
                *k = key(i as u8);
                row.share = if i < 2 { weight } else { 0.0 };
            }
            assert!(!rows.as_slices().1.is_empty());
        }
        L1Map::Small(rows)
    };
    Vault {
        relationship: Relationship::Normal,
        unread0: [0; 6],
        followers,
        unread1: [0; 0x1c],
        address: key(250),
        leader: key(249),
    }
}

fn apply(v: &mut Vault, user: User, delta: i64, prior: i64) {
    let view = AmountContext {
        perps: &[0; 4],
        rest: [0; 2],
    };
    v.add_deposit(user, delta, prior, &Time([7, 8, 9]), &view);
}

#[test]
fn paired_rows() {
    let mut cases = 0;
    let mut mismatches = 0;
    let mut by_size = [0; 4];
    let mut rows = include_str!("rational-vectors.txt")
        .lines()
        .filter(|s| !s.starts_with('#') && !s.is_empty());
    while let Some(first) = rows.next() {
        let a: Vec<_> = first.split_whitespace().collect();
        let b: Vec<_> = rows.next().unwrap().split_whitespace().collect();
        assert_eq!((&a[..3], a[3], b[3]), (&b[..3], "0", "1"));
        let bits = |s| u64::from_str_radix(s, 16).unwrap();
        let prior = a[0].parse().unwrap();
        let delta = a[1].parse().unwrap();
        let weight = f64::from_bits(bits(a[2]));
        for (j, (n, tree)) in [(2, false), (31, true), (64, false), (65, true)]
            .into_iter()
            .enumerate()
        {
            let mut v = vault(n, tree, weight);
            apply(&mut v, key(1), delta, prior);
            assert_eq!(v.followers.len(), n as usize);
            assert_eq!(v.followers.is_large(), n == 65);
            for (i, expected) in [bits(a[4]), bits(b[4])].into_iter().enumerate() {
                let row = v.followers.get(&key(i as u8)).unwrap();
                assert_eq!((row.a, row.b), (123, 456));
                assert_eq!(row.first.0, [4, 5, 6]);
                assert_eq!(row.last.0, [4, 5, 6]);
                if row.share.to_bits() != expected {
                    assert!(INCLUSIVE, "size={n} selected={i} {first}");
                    assert_eq!(row.share.to_bits(), 0);
                    assert_ne!(expected, 0);
                    mismatches += 1;
                    by_size[j] += 1;
                }
                cases += 1;
            }
        }
    }
    assert_eq!(cases, 4 * 18432);
    assert_eq!(mismatches, if INCLUSIVE { 48 } else { 0 });
    assert_eq!(by_size, [by_size[0]; 4]);
    println!("inclusive={INCLUSIVE} cases={cases} rejected={mismatches} by_size={by_size:?}");
}

#[test]
fn absent_key() {
    for (n, tree) in [
        (0, false),
        (31, true),
        (32, true),
        (63, false),
        (64, false),
        (65, true),
    ] {
        let mut v = vault(n, tree, 0.0);
        apply(&mut v, key(200), 1_000_000, 0);
        assert_eq!(v.followers.len(), n as usize + 1);
        assert_eq!(v.followers.is_large(), n >= 64 || (tree && n >= 32));
        let fresh = v.followers.get(&key(200)).unwrap();
        assert_eq!(fresh.share, 1.0);
        assert_eq!((fresh.a, fresh.b), (0, 0));
        assert_eq!(fresh.first.0, [7, 8, 9]);
        assert_eq!(fresh.last.0, [7, 8, 9]);
    }
}
