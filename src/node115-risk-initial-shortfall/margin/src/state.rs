// SPDX-License-Identifier: MIT
use crate::qty::Signed;
use rows::Positions;

#[repr(C)]
pub struct UserState {
    pub positions: Positions,
    pub words: [u64; 5],
    pub balance: Signed,
}
