//! Token lookup, in a module of its own as in the node's `l1/src/spot_meta.rs`.
use crate::ledger::{SpotMeta, Token};

impl SpotMeta {
    #[inline]
    pub fn token(&self, token: usize) -> &Token { self.tokens.get(token).unwrap() }
}
