//! Cross-crate call boundary for the node #115 order-book reconstructions in
//! `lib_pie.rs` / `lib_pic.rs`. Bodies are placeholders: only the call
//! boundary (signature, exported symbol reached through the GOT) and type
//! layouts are modelled.
#![forbid(unsafe_code)]

use core::hint::black_box;
use core::panic::Location;

/// Quantity-overflow alert sink (`0x64e4ea8` GOT slot in node #115): `(kind, &'static Location)`.
#[inline(never)]
pub fn bug_log(kind: u32, loc: &'static Location<'static>) {
    black_box((kind, loc));
}

/// Field whose destructor may unwind (keeps enum drop glue out of line and fallible).
pub struct UnwindDrop(pub u64);

impl Drop for UnwindDrop {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(self.0) == 0xdead_beef {
            panic!("drop");
        }
    }
}

macro_rules! diff_types {
    ($inner:ident, $outer:ident, $pad:expr, $size:expr, $push:ident) => {
        /// Book diff record payload; `Modify` is discriminant 2.
        #[repr(C, u64)]
        pub enum $inner {
            V0(UnwindDrop) = 0,
            V1(UnwindDrop) = 1,
            Modify { old_sz: u64, new_sz: u64, limit_px: i64, asset: usize, oid: u64, user: [u8; 20], side: u8 } = 2,
            Big([u8; $pad], UnwindDrop) = 3,
        }

        /// Pending book event; the diff record is discriminant 2.
        #[repr(C, u64)]
        pub enum $outer {
            A(UnwindDrop) = 0,
            B(UnwindDrop) = 1,
            Inner($inner) = 2,
        }

        const _: [(); $size] = [(); core::mem::size_of::<$outer>()];

        /// Instantiates `RawVec::<_>::grow_one` for the event type in this crate.
        #[inline(never)]
        pub fn $push(v: &mut Vec<$outer>, x: $outer) {
            v.push(x);
        }
    };
}
diff_types!(InnerDiff2c0, OuterDiff2c8, 0x2b0, 0x2c8, force_push_2c8);
diff_types!(InnerDiff2b0, OuterDiff2b8, 0x2a0, 0x2b8, force_push_2b8);

/// Per-asset value conversion reached through the GOT (0x64e4ee8 -> 0x3c06980 in node #115).
/// The target returns one error byte (codes 0, 1, 3, 4, 8 and 9 are stored) or a 16-byte success
/// whose second word is non-zero (100_000_000 - x with x < 100_000_000), so the result uses the
/// niche layout: error byte at +0, zero discriminant word at +8.
#[derive(Clone, Copy)]
pub enum ConvErr {
    E0, E1, E2, E3, E4, E5, E6, E7, E8, E9, E10, E11, E12, E13, E14, E15,
    E16, E17, E18, E19, E20, E21, E22, E23, E24, E25, E26, E27, E28, E29, E30,
}

/// Placeholder body; only the call boundary and the result layout are modelled.
#[inline(never)]
pub fn convert(ctx: &u64, asset: usize, value: u64, table: &u64) -> Result<(u64, core::num::NonZeroU64), ConvErr> {
    black_box((ctx, asset, table));
    match core::num::NonZeroU64::new(value) {
        Some(n) => Ok((value, n)),
        None => Err(black_box(ConvErr::E3)),
    }
}

/// Inner field of the spot-op marker event: a niche-encoded enum whose third dataless variant
/// is stored as `0x8000000000000002` (one data variant with a capacity niche).
pub enum SpotNiche {
    Data(Vec<u8>, UnwindDrop),
    N0,
    N1,
    N2,
}

/// 0x2c8-byte book event as seen by the spot op (`0x2c31ae0`): discriminant 3 carries the
/// `SpotNiche` word at `+8`; the other variants only model the size and the drop glue.
#[repr(C, u64)]
pub enum SpotEv2c8 {
    A(UnwindDrop) = 0,
    B(UnwindDrop) = 1,
    C([u8; 0x2b8], UnwindDrop) = 2,
    Marker(SpotNiche) = 3,
}

const _: [(); 0x2c8] = [(); core::mem::size_of::<SpotEv2c8>()];

/// 0x2b8-byte book event as seen by the perp cancel op (`0x2c31910`): same shape as
/// `SpotEv2c8` with a 0x10-byte shorter payload variant.
#[repr(C, u64)]
pub enum SpotEv2b8 {
    A(UnwindDrop) = 0,
    B(UnwindDrop) = 1,
    C([u8; 0x2a8], UnwindDrop) = 2,
    Marker(SpotNiche) = 3,
}

const _: [(); 0x2b8] = [(); core::mem::size_of::<SpotEv2b8>()];

/// Instantiates `RawVec::<_>::grow_one` for the 0x2b8-byte marker event type in this crate.
#[inline(never)]
pub fn force_push_spot2b8(v: &mut Vec<SpotEv2b8>, x: SpotEv2b8) {
    v.push(x);
}

/// Instantiates `RawVec::<_>::grow_one` for the spot event type in this crate.
#[inline(never)]
pub fn force_push_spot(v: &mut Vec<SpotEv2c8>, x: SpotEv2c8) {
    v.push(x);
}
