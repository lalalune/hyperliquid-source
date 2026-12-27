// SPDX-License-Identifier: MIT
use std::collections::BTreeMap;

#[repr(transparent)]
pub struct Signer([u8; 20]);

#[cfg(not(control))]
type Rows = BTreeMap<Signer, u64>;
#[cfg(control)]
type Rows = BTreeMap<[u8; 16], [u8; 16]>;

#[no_mangle]
pub fn tree_drop() -> unsafe fn(*mut Rows) {
    std::ptr::drop_in_place
}

mod jem;
#[global_allocator]
static ALLOC: jem::Jem = jem::Jem;
