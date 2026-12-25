// SPDX-License-Identifier: MIT
//! Checked sums of two amounts. Not `#[inline]`: the caller sees them only after the thin-LTO import. With two users of the
//! error's drop glue in this unit, LLVM keeps the glue out of line, as at 0x54e4cc6 in the node.

use crate::error::Error;

pub fn plus(a: u64, b: u64) -> Result<u64, Error> {
    a.checked_add(b).map_or(Err(Error::V340), Ok)
}

pub fn minus(a: u64, b: u64) -> Result<u64, Error> {
    a.checked_sub(b).map_or(Err(Error::V340), Ok)
}
