//! Behaviour of the insert as read from node #115: id choice, limits, storage switch and the error order. MIT.
use base::l1_map::L1Map;
use l1::{error::Error, table::*, users};

fn table(word: u64) -> Table {
    Table { description: format!("t{word}"), tiers: L1Map::new(), word }
}

fn empty() -> Meta {
    Meta { head: [0; 6], custom: L1Map::new() }
}

fn ids(meta: &Meta) -> Vec<(u32, u64)> {
    match &meta.custom {
        L1Map::Small(rows) => rows.iter().map(|(k, t)| (*k, t.word)).collect(),
        L1Map::Large(tree) => tree.iter().map(|(k, t)| (*k, t.word)).collect(),
    }
}

#[test]
fn an_empty_map_is_refused() {
    assert!(matches!(empty().insert_table(table(0)), Err(Error::InvalidTable)));
}

#[test]
fn ids_follow_the_seed_and_stop_at_one_hundred_tables() {
    let mut meta = users::first(50);
    for id in 51..150 {
        assert!(meta.insert_table(table(id)).is_ok());
        assert_eq!(matches!(meta.custom, L1Map::Large(_)), id > 113);
    }
    assert!(ids(&meta).into_iter().eq((50..150).map(|i| (i as u32, i))));
    assert!(matches!(meta.insert_table(table(0)), Err(Error::TooManyTables)));
    assert_eq!(meta.custom.len(), 100);
}

#[test]
fn ids_up_to_fifty_and_overflow_are_refused() {
    for (last, good) in [(0, false), (49, false), (50, true), (u32::MAX - 1, true), (u32::MAX, false)] {
        let mut meta = empty();
        meta.custom.insert(last, table(1));
        assert_eq!(meta.insert_table(table(2)).is_ok(), good, "{last}");
        assert_eq!(ids(&meta).len(), 1 + good as usize);
    }
}

#[test]
fn a_short_tree_becomes_a_ring() {
    for (len, ring) in [(1, true), (31, true), (32, false)] {
        let mut meta = empty();
        meta.custom = L1Map::Large((100..100 + len).map(|k| (k, table(k.into()))).collect());
        assert!(meta.insert_table(table(7)).is_ok());
        assert_eq!(matches!(meta.custom, L1Map::Small(_)), ring);
        assert_eq!(ids(&meta).last(), Some(&(100 + len, 7)));
    }
}
