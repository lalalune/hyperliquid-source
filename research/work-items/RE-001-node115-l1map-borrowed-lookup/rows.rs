//! MIT. Layout witnesses for Linux x86-64 node #115.
use bytes::Bytes;
use std::collections::{BTreeMap, VecDeque};

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

#[unsafe(no_mangle)]
pub fn lookup<'a>(map: &'a L1Map<String, String>, key: &str) -> Option<&'a String> {
    match map {
        L1Map::Small(rows) => rows
            .binary_search_by(|(k, _)| k.as_str().cmp(key))
            .ok()
            .and_then(|i| rows.get(i))
            .map(|p| &p.1),
        L1Map::Large(tree) => tree.get(key),
    }
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct Key(Bytes, u64);

#[unsafe(no_mangle)]
pub fn composite(rows: &VecDeque<(Key, [u64; 6])>, key: &Key) -> Result<usize, usize> {
    rows.binary_search_by(|(k, _)| k.cmp(key))
}

// Tagged layout adapted from RE-007-risk-oracle-tree-search/search.rs (MIT).
#[derive(PartialOrd, Ord, PartialEq, Eq)]
pub enum Special {
    UsdtUsdcPx,
    NativePx,
}

#[derive(PartialOrd, Ord, PartialEq, Eq)]
pub enum OracleKind {
    Spot,
    Mark,
    ExternalPerp,
}

#[derive(PartialOrd, Ord, PartialEq, Eq)]
pub enum ReferenceOracleKey {
    Special(Special),
    Perp(usize, OracleKind),
}

type Tagged = ReferenceOracleKey;

#[unsafe(no_mangle)]
pub fn wide<'a>(map: &'a L1Map<Tagged, [u64; 7]>, key: &Tagged) -> Option<&'a [u64; 7]> {
    match map {
        L1Map::Small(rows) => rows
            .binary_search_by(|(k, _)| k.cmp(key))
            .ok()
            .and_then(|i| rows.get(i))
            .map(|p| &p.1),
        L1Map::Large(tree) => tree.get(key),
    }
}
#[unsafe(no_mangle)]
pub fn narrow<'a>(map: &'a L1Map<Tagged, [u64; 5]>, key: &Tagged) -> Option<&'a [u64; 5]> {
    match map {
        L1Map::Small(rows) => rows
            .binary_search_by(|(k, _)| k.cmp(key))
            .ok()
            .and_then(|i| rows.get(i))
            .map(|p| &p.1),
        L1Map::Large(tree) => tree.get(key),
    }
}

pub fn keep() {
    std::hint::black_box((
        lookup as *const (),
        composite as *const (),
        wide as *const (),
        narrow as *const (),
    ));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_and_tree_return_the_stored_value() {
        let mut q = VecDeque::with_capacity(8);
        for _ in 0..5 {
            q.push_back((String::new(), String::new()));
            q.pop_front();
        }
        let keys = ["", "a", "a\0", "ab", "abc", "b", "é", "雪"];
        q.extend(keys.map(|s| (s.to_owned(), format!("value:{s}"))));
        assert!(!q.as_slices().1.is_empty());
        let tree = L1Map::Large(q.iter().cloned().collect());
        let ring = L1Map::Small(q);
        for m in [&ring, &tree] {
            for s in keys {
                let value = lookup(m, s).unwrap();
                let stored = match m {
                    L1Map::Small(rows) => &rows.iter().find(|p| p.0 == s).unwrap().1,
                    L1Map::Large(t) => &t[s],
                };
                assert!(std::ptr::eq(value, stored));
            }
            for miss in ["aa", "abcd", "z", "雪雪"] {
                assert_eq!(lookup(m, miss), None);
            }
        }
        assert_eq!(lookup(&L1Map::Small(VecDeque::new()), ""), None);
        assert_eq!(lookup(&L1Map::Large(BTreeMap::new()), ""), None);
    }

    #[test]
    fn multiple_tree_levels() {
        let m = L1Map::Large(
            (0..256)
                .map(|i| (format!("{i:03}"), i.to_string()))
                .collect(),
        );
        for i in 0..256 {
            assert_eq!(lookup(&m, &format!("{i:03}")), Some(&i.to_string()));
        }
        assert_eq!(lookup(&m, "256"), None);
    }

    #[test]
    fn bytes_then_unsigned_suffix() {
        assert_eq!(std::mem::offset_of!(Key, 1), 32);
        assert_eq!(std::mem::size_of::<(Key, [u64; 6])>(), 88);
        let key = |s: &'static [u8], n| Key(Bytes::from_static(s), n);
        let mut q = VecDeque::with_capacity(4);
        assert_eq!(composite(&q, &key(b"", 0)), Err(0));
        q.push_back((key(b"", 0), [0; 6]));
        q.pop_front();
        q.extend(
            [
                key(b"a", 0),
                key(b"a", u64::MAX),
                key(b"a\0", 0),
                key(b"\xff", 0),
            ]
            .map(|k| (k, [0; 6])),
        );
        assert!(!q.as_slices().1.is_empty());
        for (i, (k, _)) in q.iter().enumerate() {
            assert_eq!(composite(&q, k), Ok(i));
        }
        assert_eq!(composite(&q, &key(b"", 0)), Err(0));
        assert_eq!(composite(&q, &key(b"a", 1 << 63)), Err(1));
        assert_eq!(composite(&q, &key(b"b", 0)), Err(3));
        assert_eq!(composite(&q, &key(b"\xff", 1)), Err(4));
    }

    #[test]
    fn tagged_paths_agree_on_both_widths() {
        use OracleKind::*;
        use ReferenceOracleKey::{Perp, Special as Price};
        use Special::*;
        let keys = || {
            [
                Price(UsdtUsdcPx),
                Price(NativePx),
                Perp(0, Mark),
                Perp(usize::MAX, Spot),
                Perp(usize::MAX, ExternalPerp),
            ]
        };
        assert_eq!(std::mem::size_of::<Tagged>(), 16);
        for tree in [false, true] {
            let values = keys()
                .into_iter()
                .enumerate()
                .map(|(i, k)| (k, [i as u64; 7]));
            let a = if tree {
                L1Map::Large(values.collect())
            } else {
                L1Map::Small(values.collect())
            };
            let values = keys()
                .into_iter()
                .enumerate()
                .map(|(i, k)| (k, [i as u64; 5]));
            let b = if tree {
                L1Map::Large(values.collect())
            } else {
                L1Map::Small(values.collect())
            };
            for (i, k) in keys().iter().enumerate() {
                assert_eq!(wide(&a, k), Some(&[i as u64; 7]));
                assert_eq!(narrow(&b, k), Some(&[i as u64; 5]));
            }
            assert!(wide(&a, &Perp(0, Spot)).is_none());
            assert!(narrow(&b, &Perp(usize::MAX, Mark)).is_none());
        }
    }
}
