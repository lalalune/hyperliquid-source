// SPDX-License-Identifier: MIT
// Independently authored layout probe; no economic interpretation of fields.
use std::{collections::BTreeMap, num::NonZeroU8};
#[repr(C)]
#[derive(Debug, PartialEq, Eq)]
pub struct Row {
    pub opaque: [u64; 2],
    pub deduction: u64,
    pub leverage: NonZeroU8,
}
impl Clone for Row {
    fn clone(&self) -> Self {
        Self { opaque: self.opaque, deduction: self.deduction, leverage: self.leverage }
    }
}
#[unsafe(no_mangle)]
#[inline(never)]
pub fn clone_table(rows: &BTreeMap<u64, Row>) -> BTreeMap<u64, Row> { rows.clone() }
