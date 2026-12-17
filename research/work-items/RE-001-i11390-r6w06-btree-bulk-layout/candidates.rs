// SPDX-License-Identifier: MIT
// Authored layout probes, not recovered application types.
#![deny(unsafe_op_in_unsafe_fn)]
use std::collections::BTreeMap;
#[repr(C)]
pub struct Drop88 { pub words: Vec<u64>, pub rest: [u64; 8] }
macro_rules! probe {
    ($name:ident, $k:ty, $v:ty) => {
        #[no_mangle]
        #[inline(never)]
        pub fn $name(input: Vec<($k, $v)>) -> BTreeMap<$k, $v> {
            input.into_iter().collect()
        }
    }
}
probe!(k16_v80, [u8; 16], [u64; 10]);
probe!(k16_v88, [u8; 16], [u64; 11]);
probe!(k16_v96, [u8; 16], [u64; 12]);
probe!(k20_v80, [u8; 20], [u64; 10]);
probe!(k20_v88, [u8; 20], [u64; 11]);
probe!(k20_v96, [u8; 20], [u64; 12]);
probe!(k24_v80, [u8; 24], [u64; 10]);
probe!(k24_v88, [u8; 24], [u64; 11]);
probe!(k24_v96, [u8; 24], [u64; 12]);
probe!(k20_v88_drop, [u8; 20], Drop88);
const _: () = assert!(std::mem::size_of::<Drop88>() == 88);
const _: () = assert!(std::mem::align_of::<Drop88>() == 8);
