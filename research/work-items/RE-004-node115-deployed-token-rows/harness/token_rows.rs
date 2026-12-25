//! 0x2379dc0: one state row for each token of a deployer.
#[cfg(not(test))]
mod jem;

use callee::{Address, SpotMeta};
use std::hint::black_box;

/// A state row, 0xd8 bytes. The node drops it out of line; the split into fields is a guess.
#[repr(C)]
pub struct Row {
    pub supply: Option<u64>,
    pub names: [String; 3],
    pub lists: [Vec<u64>; 2],
    pub rest: [u64; 10],
}

const _: () = assert!(size_of::<Row>() == 0xd8 && size_of::<Option<Row>>() == 0xd8);

/// Rows of the tokens that `user` deployed. The second closure is a stand-in for `0x2a918f0`.
#[inline(always)]
fn rows<'a>(meta: &'a SpotMeta, user: Address, start: &'a u64, end: &'a u64) -> impl Iterator<Item = Row> + 'a {
    (0..meta.tokens.len()).map(|token| token as u64).filter(move |token| meta.token(*token).deployer == Some(user)).filter_map(move |token| {
        if token < *start || token >= *end {
            return None;
        }
        let mut digits = Vec::new();
        let mut left = token;
        while left > 0 {
            digits.push(left % 10);
            left /= 10;
        }
        let names = [format!("token {token}"), format!("{token:#x} of {}", meta.tokens.len()), format!("{digits:?}")];
        let others = (0..meta.tokens.len() as u64).filter(|other| meta.token(*other).deployer.is_none()).collect();
        Some(Row { supply: digits.first().copied(), names, lists: [digits, others], rest: [token; 10] })
    })
}

#[inline(never)]
pub fn token_rows(meta: &SpotMeta, user: &Address, start: &u64, end: &u64) -> Vec<Row> {
    rows(meta, *user, start, end).collect()
}

/// A second user, as in the node, keeps the collector out of line.
#[inline(never)]
pub fn token_row_count(meta: &SpotMeta, user: &Address, start: &u64, end: &u64) -> usize {
    black_box(rows(meta, *user, start, end).collect::<Vec<_>>()).len()
}

pub fn keep() -> usize {
    black_box(token_rows as *const () as usize) ^ black_box(token_row_count as *const () as usize)
}

#[cfg(test)]
mod tests {
    use super::*;
    use callee::Token;

    const A: Address = Address([1; 20]);
    const B: Address = Address([2; 20]);

    fn run(user: Address, start: u64, end: u64) -> Vec<u64> {
        let meta = SpotMeta::new([Some(A), None, Some(B), Some(A), Some(A), Some(A), Some(A), Some(A)].map(Token::new).into());
        let rows = token_rows(&meta, &user, &start, &end);
        assert_eq!(rows.len(), token_row_count(&meta, &user, &start, &end));
        rows.iter().map(|row| row.rest[0]).collect()
    }

    #[test]
    fn rows_follow_the_token_numbers() {
        assert_eq!(run(A, 0, 9), [0, 3, 4, 5, 6, 7]);
        assert_eq!(run(B, 0, 9), [2]);
        assert_eq!(run(Address([0; 20]), 0, 9), []);
    }

    #[test]
    fn tokens_without_a_row_are_left_out() {
        assert_eq!(run(A, 3, 7), [3, 4, 5, 6]);
        assert_eq!(run(A, 8, 9), []);
    }
}
