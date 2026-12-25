// SPDX-License-Identifier: MIT
//! RE-006 3915. Per-maker match step of node 115: 0x5911dd0 (exchange layout N = 234) and 0x5912740 (N = 600).
//! Static comparison only; nothing built is run.
#![allow(dead_code, improper_ctypes_definitions, clippy::all)]
pub mod model;
mod step;
use model::*;
/// Keep both instances alive through ThinLTO.
#[inline(never)]
pub fn anchor() {
    std::hint::black_box(step::step_234 as fn(u64, &Resting, &Exch<234>, &Taker, u64) -> Out);
    std::hint::black_box(step::step_600 as fn(u64, &Resting, &Exch<600>, &Taker, u64) -> Out);
}
pub const fn same(a: usize, b: usize) { if a != b { panic!("layout") } }
pub const LAY: () = {
    same(std::mem::offset_of!(Resting, terms) + std::mem::offset_of!(Terms, linked), 0x78);
    same(std::mem::offset_of!(Resting, terms) + std::mem::offset_of!(Terms, reduce_only), 0xc0);
    same(std::mem::offset_of!(Resting, sz), 0xe0); same(std::mem::offset_of!(Resting, user), 0xf8);
    same(std::mem::offset_of!(Taker, builder), 0x10); same(std::mem::offset_of!(Taker, w48), 0x48); same(std::mem::offset_of!(Taker, px), 0x50);
    same(std::mem::offset_of!(Taker, user), 0x60); same(std::mem::offset_of!(Taker, side), 0x74); same(std::mem::offset_of!(Taker, cloid), 0x75);
    same(std::mem::offset_of!(Exch<234>, clock), 0x60); same(std::mem::offset_of!(Exch<234>, dexes), 0x7c0); same(std::mem::offset_of!(Exch<600>, dexes), 0x1330);
    same(std::mem::offset_of!(Exch<234>, fees), 0x7d8); same(std::mem::offset_of!(Exch<234>, flag), 0xb9a); same(std::mem::offset_of!(Exch<600>, flag), 0x170a);
    same(size_of::<Dex>(), 0x510); same(size_of::<Fill>(), 0x120);  same(size_of::<Rec>(), 0x278); same(size_of::<Option<Rec>>(), 0x278);
    same(std::mem::offset_of!(Rec, clock), 0x268); same(std::mem::offset_of!(Rec, side), 0x274);
    same(size_of::<Out>(), 0x2a8); same(std::mem::offset_of!(Out, err), 0x278); same(std::mem::offset_of!(Out, limit), 0x298); same(std::mem::offset_of!(Out, cancel), 0x2a0);
    same(size_of::<FeeReq>(), 0x30); same(std::mem::offset_of!(FeeReq, mode), 0x2c);
};
