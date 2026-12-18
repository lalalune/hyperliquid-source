// SPDX-License-Identifier: MIT
//! Output vector element. Keep the growth specialization in this crate.
#[derive(Debug, PartialEq, Eq)]
#[repr(C)]
pub struct Entry(pub usize, pub bool, pub u64);
pub fn append(v: &mut Vec<Entry>, item: Entry) {
    v.push(item)
}
