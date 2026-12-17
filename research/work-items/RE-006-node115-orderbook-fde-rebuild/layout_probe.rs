// SPDX-License-Identifier: MIT
// Layout probe for the ordnew entry record S (0xc8 B at rsp+0x48 in 0x2415580). The target stores
// its fields in the order k, o, user, meta, px, w, v but at the offsets o 0x0, v 0x48, w 0x60,
// meta 0x98, px 0xa0, k 0xa8, user 0xb4. Prints the offsets rustc gives a repr(Rust) struct
// declared in that store order, for a few field types.
// Build: rustc +1.95.0 --edition=2021 -O layout_probe.rs -o /tmp/layout_probe && /tmp/layout_probe
use core::mem::offset_of;
pub struct W { pub s: String, pub z: [u64; 4] }
#[repr(u8)]
pub enum K2 { A, B, C([u8; 6]) }
#[repr(C)]
pub struct O2 { pub a: u64, pub b: *const u8, pub c: u64, pub d: u8, pub k: K2, pub f: u64, pub asset: usize, pub g: u8, pub h: u8, pub cl: Option<[u8; 16]> }
pub struct O3 { pub a: u64, pub b: &'static u8, pub c: u64, pub d: u8, pub k: K2, pub f: u64, pub asset: usize, pub g: u8, pub h: u8, pub cl: Option<[u8; 16]> }
macro_rules! probe {
    ($n:ident, $o:ty, $m:ty, $v:ty) => {{
        pub struct $n<'a> { pub k: [u32; 3], pub o: $o, pub user: [u8; 20], pub meta: $m, pub px: u64, pub w: Option<W>, pub v: $v, pub _l: core::marker::PhantomData<&'a ()> }
        println!("{:<36} o={:#x} v={:#x} w={:#x} meta={:#x} px={:#x} k={:#x} user={:#x} size={:#x}", stringify!($o, $m, $v), offset_of!($n, o), offset_of!($n, v), offset_of!($n, w), offset_of!($n, meta), offset_of!($n, px), offset_of!($n, k), offset_of!($n, user), core::mem::size_of::<$n>());
    }};
}
fn main() {
    probe!(P1, O2, &'a Vec<u8>, Vec<u64>);
    probe!(P2, O3, &'a Vec<u8>, Vec<u64>);
    probe!(P3, O2, *const Vec<u8>, Vec<u64>);
    probe!(P4, O2, &'a Vec<u8>, Option<Vec<u64>>);
}
