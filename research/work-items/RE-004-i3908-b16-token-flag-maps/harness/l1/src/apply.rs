#![forbid(unsafe_code)]
//! Pair lookup for a token.

use crate::flags::State;

impl State {
    #[inline]
    pub fn has_base_pair(&self, token: usize) -> bool {
        self.meta.token(token).spots.iter().any(|&spot| self.meta.spot(spot)[1] == 0)
    }
}
