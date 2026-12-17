// SPDX-License-Identifier: MIT
// RE-008 / 3926 stand-in for the struct whose derived Ord::cmp is 0x5828f80 in node 115.
// Field names and the enum variants are placeholders; only types, order and layout are modelled.
use std::cmp::Ordering;
#[derive(PartialEq, Eq, PartialOrd, Ord, Clone, Copy)]
pub enum E { A, B, C }
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct S { pub a: String, pub b: u8, pub c: String, pub d: u32, pub e: E }
const _: () = assert!(std::mem::offset_of!(S, a) == 0 && std::mem::offset_of!(S, c) == 0x18
    && std::mem::offset_of!(S, d) == 0x30 && std::mem::offset_of!(S, e) == 0x34
    && std::mem::offset_of!(S, b) == 0x35 && std::mem::size_of::<S>() == 0x38);
// inline(never) stands in for the node keeping the derived cmp out of line (reached by a tail jump).
#[no_mangle]
#[inline(never)]
pub fn cmp_s(x: &S, y: &S) -> Ordering { x.cmp(y) }
