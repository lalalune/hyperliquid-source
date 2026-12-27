// SPDX-License-Identifier: MIT
//! Give the two distinct Arc last-owner paths external definitions.
//! These opaque payloads model no scheduler internals.
use std::sync::Arc;
pub struct First(pub [u64; 2]);
pub struct Second(pub [u64; 4]);
#[inline(never)]
pub fn release(a: Arc<First>, b: Arc<Second>) {
    drop((a, b));
}
