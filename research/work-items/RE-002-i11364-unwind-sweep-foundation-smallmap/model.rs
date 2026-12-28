use alt_evm_primitives::{Address, FixedBytes};
use alt_state_decode::{
    exch::{Annotation, Perp, Spot},
    votes::UnvalidatedReferenceOracleConfigChange,
};
use map_rows::{TokenName, User};
use small_map::SmallMap;

fn check<K: Ord, V>(
    key: impl Fn(usize) -> K,
    value: impl Fn(usize) -> V,
    build: fn(Vec<(K, V)>) -> Option<SmallMap<K, V>>,
    inspect: impl Fn(&V, usize),
) {
    for n in [0, 1, 2, 19, 20, 21, 22, 63, 64, 65, 66, 129] {
        let make = || {
            let mut pairs = Vec::with_capacity(n + 23);
            pairs.extend((0..n).rev().map(|i| (key(i), value(i))));
            pairs
        };
        match build(make()).expect("distinct keys") {
            SmallMap::Small(q) => {
                assert!(n <= 64);
                assert_eq!((q.len(), q.capacity()), (n, n));
                for (i, (k, v)) in q.iter().enumerate() {
                    assert!(*k == key(i));
                    inspect(v, i);
                }
            }
            SmallMap::Large(tree) => {
                assert!(n > 64);
                assert_eq!(tree.len(), n);
                for (i, (k, v)) in tree.iter().enumerate() {
                    assert!(*k == key(i));
                    inspect(v, i);
                }
            }
        }
        if n >= 2 {
            let mut duplicate = make();
            duplicate[0].0 = key(0);
            assert!(build(duplicate).is_none());
        }
    }
}

fn text(i: usize) -> String {
    format!("symbol-{i:04}")
}
fn user(i: usize) -> User {
    User([i as u8; 20])
}
fn inspect_user(v: &User, i: usize) {
    assert_eq!(v.0, [i as u8; 20]);
}

#[test]
fn raw_text_user() {
    check(text, user, map_rows::strings, inspect_user);
}
#[test]
fn wrapped_text_user() {
    check(|i| TokenName(text(i)), user, map_rows::names, inspect_user);
}
#[test]
fn oracle_change() {
    check(
        text,
        |i| UnvalidatedReferenceOracleConfigChange {
            m: None,
            n: None,
            r: None,
            k: Some(i % 2 == 0),
            c: None,
        },
        map_rows::changes,
        |v, i| assert_eq!(v.k, Some(i % 2 == 0)),
    );
}
#[test]
fn annotations() {
    check(
        Perp,
        |i| Annotation {
            last_update_time: Default::default(),
            category: text(i),
            description: String::new(),
            display_name: None,
            keywords: vec![text(i)],
        },
        map_rows::annotations,
        |v, i| assert_eq!(v.keywords, [text(i)]),
    );
}
#[test]
fn ranges() {
    check(
        Spot,
        |_| None,
        map_rows::ranges,
        |v, _| assert!(v.is_none()),
    );
}
#[test]
fn pending() {
    check(
        |i| Address(FixedBytes([i as u8; 20])),
        |_| Vec::new(),
        map_rows::pending,
        |v, _| assert!(v.is_empty()),
    );
}
