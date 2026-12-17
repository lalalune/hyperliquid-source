//! Two-level key order observed in the node #115 deque searches.
//! The price names follow RE-015's duration search. The other row widths
//! establish the same ordering without identifying the application types.

use crate::ring_search;
use std::collections::VecDeque;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Scalar {
    UsdtUsdcPx,
    NativePx,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Kind {
    Spot,
    Mark,
    ExternalPerp,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Key {
    Scalar(Scalar),
    Pair(u64, Kind),
}

impl Key {
    /// Search sorted compact rows. A miss returns the logical insertion index.
    pub fn locate<V>(&self, rows: &VecDeque<(Self, V)>) -> Result<usize, usize> {
        ring_search::search(rows, self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scalar_order_and_unsigned_pair_ties_across_wrap() {
        let cases = [
            Key::Scalar(Scalar::UsdtUsdcPx),
            Key::Scalar(Scalar::NativePx),
            Key::Pair(0, Kind::ExternalPerp),
            Key::Pair(1, Kind::Spot),
            Key::Pair(1, Kind::Mark),
            Key::Pair(1, Kind::ExternalPerp),
            Key::Pair(1 << 63, Kind::Mark),
            Key::Pair(u64::MAX, Kind::Spot),
        ];
        let mut rows = VecDeque::with_capacity(cases.len());
        rows.extend(cases.map(|key| (key, [0u64; 5])));
        for _ in 0..rows.len() {
            for (i, &key) in cases.iter().enumerate() {
                assert_eq!(key.locate(&rows), Ok(i));
            }
            assert_eq!(Key::Pair(0, Kind::Spot).locate(&rows), Err(2));
            assert_eq!(Key::Pair(1 << 63, Kind::Spot).locate(&rows), Err(6));
            assert_eq!(Key::Pair(u64::MAX, Kind::Mark).locate(&rows), Err(8));
            let head = rows.pop_front().unwrap();
            rows.push_back(head);
            for (row, key) in rows.iter_mut().zip(cases) {
                row.0 = key;
            }
        }
    }
}
