// SPDX-License-Identifier: MIT
//! Node #115: the Addr Display impl that User::fmt calls, kept in its own crate so callers load it through the GOT.
use std::fmt;
#[derive(Clone, Copy)]
pub struct Addr(pub [u8; 20]);
impl fmt::Display for Addr {
    #[inline(never)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("addr")
    }
}

