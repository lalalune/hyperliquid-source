//! 0x5b96410 and 0x5b8f0e0: tokens of a set whose deployer is the one that a user stands for.
#[cfg(not(test))]
mod jem;

use callee::{Address, State};
use std::{collections::BTreeSet, hint::black_box};

/// Tokens whose row has the deployer given by the first set of addresses.
#[inline(never)]
pub fn first_tokens(tokens: BTreeSet<u64>, state: &State, user: &Address) -> BTreeSet<u64> {
    tokens
        .into_iter()
        .filter(|token| {
            let deployer = &state.token(*token).deployer;
            state.first_deployer(*user) == *deployer
        })
        .collect()
}

/// The same with the second set.
#[inline(never)]
pub fn second_tokens(tokens: BTreeSet<u64>, state: &State, user: &Address) -> BTreeSet<u64> {
    tokens
        .into_iter()
        .filter(|token| {
            let deployer = &state.token(*token).deployer;
            state.second_deployer(*user) == *deployer
        })
        .collect()
}

pub fn keep() -> usize {
    black_box(first_tokens as *const () as usize) ^ black_box(second_tokens as *const () as usize)
}

#[cfg(test)]
mod tests {
    use super::*;
    use callee::{Listed, Token};

    const A: Address = Address([1; 20]);
    const B: Address = Address([2; 20]);

    fn state() -> Box<State> {
        let rows = [None, Some(A), Some(B), Some(A), None, Some(Address([0; 20]))];
        State::new(rows.map(Token::new).into(), Listed(vec![A]), Listed(vec![B]))
    }

    fn run(tokens: &[u64], user: Address) -> [Vec<u64>; 2] {
        let (state, set) = (state(), BTreeSet::from_iter(tokens.iter().copied()));
        [first_tokens, second_tokens].map(|f| f(set.clone(), &state, &user).into_iter().collect())
    }

    #[test]
    fn a_user_keeps_the_tokens_it_deployed() {
        assert_eq!(run(&[0, 1, 2, 3, 4, 5], Address([3; 20])), [vec![], vec![]]);
        assert_eq!(run(&[0, 1, 2, 3, 4], B)[0], [2]);
        assert_eq!(run(&[0, 1, 2, 3, 4], A)[1], [1, 3]);
        assert_eq!(run(&[], A), [vec![], vec![]]);
    }

    #[test]
    fn listed_users_and_zero_keep_the_tokens_without_a_deployer() {
        assert_eq!(run(&[0, 1, 2, 3, 4], A)[0], [0, 4]);
        assert_eq!(run(&[0, 1, 2, 3, 4], B)[1], [0, 4]);
        assert_eq!(run(&[0, 1, 2, 3, 4, 5], Address::zero()), [[0, 4], [0, 4]]);
    }

    #[test]
    #[should_panic]
    fn a_token_needs_a_row() {
        run(&[6], A);
    }
}
