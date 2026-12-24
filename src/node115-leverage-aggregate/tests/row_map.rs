//! Row order of `RowMap` and the bytes of `write_user_to_data` on small
//! hand-made states. The #115 vectors are replayed in
//! `src/exchange/tests/perp_rest_index_bytes_115.rs`.
use node115_leverage_aggregate::{
    write_open_order_tracker, write_user_to_data, Row, RowMap, User, Users,
};

fn keys(map: &RowMap<u64, char>) -> Vec<u64> {
    map.rows().iter().map(|(k, _)| *k).collect()
}

#[test]
fn new_keys_go_last_and_a_removal_moves_the_last_row_in() {
    let mut map = RowMap::from([(5, 'a'), (1, 'b'), (2, 'c'), (9, 'd')]);
    assert_eq!(keys(&map), [5, 1, 2, 9]);
    // A present key keeps its row.
    assert_eq!(map.insert(1, 'B'), Some('b'));
    *map.entry(2).or_insert('x') = 'C';
    assert_eq!(keys(&map), [5, 1, 2, 9]);
    assert_eq!(map.remove(&5), Some('a'));
    assert_eq!(keys(&map), [9, 1, 2]);
    assert_eq!(map.remove(&2), Some('C'));
    assert_eq!(keys(&map), [9, 1]);
    assert_eq!(map.remove(&2), None);
    *map.entry(7).or_default() = 'e';
    assert_eq!(keys(&map), [9, 1, 7]);
    // Lookups follow the moved rows.
    assert_eq!((map[&9], map[&1], map.get(&7)), ('d', 'B', Some(&'e')));
    assert_eq!(map.by_key().map(|(k, _)| *k).collect::<Vec<_>>(), [1, 7, 9]);
    assert_eq!(map.remove(&7), Some('e'));
    assert_eq!(map.remove(&9), Some('d'));
    assert_eq!(map.remove(&1), Some('B'));
    assert!(map.is_empty() && !map.contains_key(&1));
}

#[test]
fn equality_ignores_row_order_and_rows_does_not() {
    let one = RowMap::from([(1, 'a'), (2, 'b')]);
    let other = RowMap::from([(2, 'b'), (1, 'a')]);
    assert_eq!(one, other);
    assert_ne!(one.rows(), other.rows());
    assert_ne!(one, RowMap::from([(1, 'a'), (2, 'c')]));
    assert_ne!(one, RowMap::from([(1, 'a')]));
}

#[test]
fn field_bytes_of_small_states() {
    let bytes = |users: &Users, named| {
        let mut out = Vec::new();
        write_user_to_data(users, named, &mut out);
        out
    };
    let mut users = Users::new();
    assert_eq!(bytes(&users, false), [0x90]);
    users.insert(
        [0xab; 20],
        User {
            assets: RowMap::new(),
            aggregate: 0,
        },
    );
    let mut head = vec![0x91, 0x92, 0xd9, 42, b'0', b'x'];
    head.extend([b'a', b'b'].repeat(20));
    assert_eq!(bytes(&users, false), [&head[..], &[0x90]].concat());
    assert_eq!(bytes(&users, true), [&head[..], &[0x80]].concat());
    let user = users.get_mut(&[0xab; 20]).unwrap();
    user.aggregate = 0x80;
    user.assets.insert(
        300,
        Row {
            price: 7,
            side_values: [1, 2],
            side_quantities: [3, 4],
            size: -33,
            leverage: 20,
        },
    );
    let plain = [
        0x92, 0xcc, 0x80, 0x91, 0x92, 0xcd, 1, 44, 0x95, 0x92, 1, 2, 0x92, 3, 4, 0xd0, 0xdf, 7, 20,
    ];
    assert_eq!(bytes(&users, false), [&head[..], &plain].concat());
    let named = [
        0x82, 0xa1, b'e', 0xcc, 0x80, 0xa1, b'a', 0x91, 0x92, 0xcd, 1, 44, 0x85, 0xa1, b'n', 0x92,
        1, 2, 0xa1, b's', 0x92, 3, 4, 0xa1, b'P', 0xd0, 0xdf, 0xa1, b'p', 7, 0xa1, b'l', 20,
    ];
    assert_eq!(bytes(&users, true), [&head[..], &named].concat());
}

/// A value closure that panics leaves no key behind.
#[test]
fn a_panicking_value_leaves_the_map_as_it_was() {
    let mut map = RowMap::from([(5, 'a')]);
    let hit = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        map.entry(7).or_insert_with(|| panic!("no value"));
    }));
    assert!(hit.is_err());
    assert_eq!(
        (map.len(), map.get(&7), map.contains_key(&7)),
        (1, None, false)
    );
    map.insert(7, 'b');
    assert_eq!(keys(&map), [5, 7]);
}

/// 0x448161a..0x44816ba on a Clearinghouse without resting-margin users.
#[test]
fn tracker_field_without_users() {
    let users = Users::new();
    let mut plain = Vec::new();
    write_open_order_tracker(&users, false, &mut plain);
    assert_eq!(plain, [0x91, 0x90]);
    let mut named = Vec::new();
    write_open_order_tracker(&users, true, &mut named);
    let want = [
        &[0xb2][..],
        b"open_order_tracker",
        &[0x81, 0xac],
        b"user_to_data",
        &[0x90],
    ]
    .concat();
    assert_eq!(named, want);
}
