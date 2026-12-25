//! Account scan in the spot collector at 0x3914b40.
use crate::{collector::Row, selection::CollectionKeys};
use std::collections::{BTreeMap, VecDeque};

/// Logical views of the two sorted maps. The last two value words
/// are retained for stride but have no assigned meaning here.
pub enum Balances<'a> {
    Ring(&'a VecDeque<(usize, [u64; 3])>),
    Tree(&'a BTreeMap<usize, [u64; 3]>),
}

impl Balances<'_> {
    fn amount(&self, token: usize) -> Option<u64> {
        match self {
            Self::Ring(rows) => {
                let index = rows.binary_search_by_key(&token, |row| row.0).ok()?;
                Some(rows.get(index)?.1[0])
            }
            Self::Tree(rows) => Some(rows.get(&token)?[0]),
        }
    }
}

/// Append one input partition in encounter order. Only the first
/// tagged user is excluded, even when the second user holds funds.
pub fn fold<'a>(
    keys: &CollectionKeys,
    accounts: impl IntoIterator<Item = ([u8; 20], Balances<'a>)>,
    output: &mut Vec<Row>,
) {
    for (key, balances) in accounts {
        if key == keys.users[0] {
            continue;
        }
        if let Some(amount) = balances.amount(keys.tokens[0]).filter(|&n| n != 0) {
            output.push(Row {
                key,
                opaque: [0; 4],
                value: [keys.tokens[1] as u64, amount],
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn append_across_partitions() {
        let keys = CollectionKeys {
            users: [[1; 20], [2; 20]],
            tokens: [5, 7],
        };
        let tree = BTreeMap::from([(5, [0, 1, 1]), (7, [9, 1, 1])]);
        let ring = VecDeque::from([(5, [u64::MAX, 0, 0])]);
        let mut out = Vec::new();
        fold(
            &keys,
            [
                ([1; 20], Balances::Ring(&ring)),
                ([2; 20], Balances::Ring(&ring)),
            ],
            &mut out,
        );
        fold(
            &keys,
            [
                ([3; 20], Balances::Tree(&tree)),
                ([4; 20], Balances::Ring(&ring)),
            ],
            &mut out,
        );
        assert_eq!(out.len(), 2);
        assert_eq!([out[0].key, out[1].key], [[2; 20], [4; 20]]);
        assert!(out.iter().all(|row| row.value == [7, u64::MAX]));
    }
}
