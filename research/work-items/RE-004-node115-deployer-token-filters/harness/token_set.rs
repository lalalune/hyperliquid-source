//! 0x22c08f0: `BTreeSet::from_iter` for the filter of `first_tokens`, with the `Vec` collector inside.
#[cfg(not(test))]
mod jem;

use callee::{Address, State};
use std::{collections::BTreeSet, hint::black_box};

/// Tokens whose row has the deployer given by the first set of addresses.
#[inline(never)]
pub fn token_set(tokens: BTreeSet<u64>, state: &State, user: &Address) -> BTreeSet<u64> {
    tokens
        .into_iter()
        .filter(|token| {
            let deployer = &state.token(*token).deployer;
            state.deployer_of(*user) == *deployer
        })
        .collect()
}

pub fn keep() -> usize {
    black_box(token_set as *const () as usize)
}

#[cfg(test)]
mod tests {
    use super::*;
    use callee::{Listed, Token};

    #[test]
    fn keeps_the_tokens_of_the_deployer() {
        let [a, b] = [Address([1; 20]), Address([2; 20])];
        let rows = (0..90).map(|i| Token::new([None, Some(a), Some(b)][i % 3])).collect();
        let state = State::new(rows, Listed(vec![a]), Listed(vec![b]));
        let run = |user| token_set((0..90).collect(), &state, &user).into_iter().collect::<Vec<_>>();
        assert_eq!(run(a), (0..90).step_by(3).collect::<Vec<_>>());
        assert_eq!(run(Address::zero()), (0..90).step_by(3).collect::<Vec<_>>());
        assert_eq!(run(b), (2..90).step_by(3).collect::<Vec<_>>());
        assert_eq!(run(Address([3; 20])), []);
        assert!(token_set(BTreeSet::new(), &state, &b).is_empty());
    }
}
