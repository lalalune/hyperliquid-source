// SPDX-License-Identifier: MIT
//! The map of lending reserves by token.
use base::L1Map;

pub struct Reserve(pub [u64; 22]);
#[repr(transparent)]
pub struct Reserves(pub L1Map<u64, Reserve>);
impl Reserves {
    pub fn contains(&self, token: u64) -> bool {
        self.0.contains_key(&token)
    }
}
