// SPDX-License-Identifier: MIT
//! Snapshot consumer at 0x2348510. Only the metadata fields read here are modeled.
#[allow(dead_code)]
#[path = "main.rs"]
mod reader;
pub use reader::{Map, Spot};

pub struct Token<'a> {
    pub name: &'a str,
    pub decimals: u8,
}

/// The two lookups have separate call sites. Only the first result enters the row.
pub trait Classes {
    /// Some for tags 0 and 1 (false and true), None for both absent and error.
    fn pair_side(&self, index: u64) -> Option<(u64, bool)>;
    fn check_class(&self, index: u64);
}

#[derive(Debug, PartialEq)]
pub struct Row {
    pub name: String,
    pub index: u64,
    pub quantity: f64,
}

const DIVISORS: [f64; 256] = {
    let mut table = [1.0; 256];
    let mut i = 1;
    while i < table.len() {
        table[i] = table[i - 1] * 10.0;
        i += 1;
    }
    table
};

#[inline(never)]
pub fn scale(amount: u64, decimals: u8) -> f64 {
    amount as f64 / DIVISORS[decimals as usize]
}

pub fn snapshot_rows(
    s: &Spot,
    key: &[u8; 20],
    tokens: &[Token<'_>],
    classes: &impl Classes,
) -> Vec<Row> {
    rows(&reader::snapshot(s, key), tokens, classes)
}

pub fn rows(inner: &Map<u64, u64>, tokens: &[Token<'_>], classes: &impl Classes) -> Vec<Row> {
    let convert = |(&index, &amount): (&u64, &u64)| {
        let token = || tokens.get(index as usize).unwrap();
        let name = match classes.pair_side(index) {
            Some((id, side)) => {
                let code = id.saturating_mul(10).saturating_add(u64::from(side));
                format!("+{code}")
            }
            None if index == 0 => String::from("USDC"),
            None => token().name.to_owned(),
        };
        classes.check_class(index);
        Row {
            name,
            index,
            quantity: scale(amount, token().decimals),
        }
    };
    match inner {
        Map::Flat(rows) => rows.iter().map(|(k, v)| convert((k, v))).collect(),
        Map::Tree(tree) => tree.iter().map(convert).collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::VecDeque;

    #[derive(Default)]
    struct Fixture(RefCell<Vec<u64>>);
    impl Classes for Fixture {
        fn pair_side(&self, index: u64) -> Option<(u64, bool)> {
            match index {
                1 => Some((7, false)),
                2 => Some((7, true)),
                3 => Some((u64::MAX / 10 + 1, true)),
                _ => None,
            }
        }
        fn check_class(&self, index: u64) {
            self.0.borrow_mut().push(index);
        }
    }

    #[test]
    fn both_orders_and_labels() {
        let mut q = VecDeque::with_capacity(5);
        q.extend([(0, 0); 5]);
        q.pop_front();
        q.push_back((4, 123));
        for (i, row) in q.iter_mut().enumerate() {
            row.0 = i as u64;
        }
        assert!(!q.as_slices().1.is_empty());
        let tokens = [const {
            Token {
                name: "other",
                decimals: 2,
            }
        }; 5];
        for inner in [Map::Tree(q.iter().copied().collect()), Map::Flat(q)] {
            let classes = Fixture::default();

            assert!(rows(&Map::default(), &tokens, &classes).is_empty());
            let rows = rows(&inner, &tokens, &classes);
            assert_eq!(*classes.0.borrow(), [0, 1, 2, 3, 4]);
            assert_eq!(
                rows.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(),
                ["USDC", "+70", "+71", "+18446744073709551615", "other"]
            );
            assert_eq!(rows[4].quantity, 1.23);
            assert_eq!(rows[0].quantity, 0.0);
        }
    }

    #[test]
    fn paired_zero_still_requires_metadata() {
        struct Zero;
        impl Classes for Zero {
            fn pair_side(&self, _: u64) -> Option<(u64, bool)> {
                Some((0, false))
            }
            fn check_class(&self, _: u64) {}
        }
        let inner = Map::Flat(VecDeque::from([(0, 1)]));
        let tokens = [Token {
            name: "",
            decimals: 0,
        }];
        assert_eq!(rows(&inner, &tokens, &Zero)[0].name, "+0");
        assert!(std::panic::catch_unwind(|| rows(&inner, &[], &Zero)).is_err());
    }

    #[test]
    fn unsigned_rounding() {
        assert_eq!(scale(u64::MAX, 0), 18446744073709551616.0);
        assert_ne!(scale(1, 25), 1.0 / 1e25);
    }
}
