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
            Remove { _a: core::mem::MaybeUninit<[u64; 2]>, limit_px: u64, asset: usize, oid: u64, user: [u8; 20], side: u8 } = 3,
            Big([u8; $pad], UnwindDrop) = 4,
        }

        /// Pending book event; the diff record is discriminant 2.
        #[repr(C, u64)]
        pub enum $outer {
            A(UnwindDrop) = 0,
            B(UnwindDrop) = 1,
            Inner($inner) = 2,
            Flush(Marker) = 3,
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

/// One-byte price conversion error.
#[derive(Clone, Copy)]
pub enum PxErr {
    A,
    B,
}

pub struct PxCtx(pub [u64; 4]);
pub struct PxExtra(pub [u64; 4]);

/// Conversion outcome: `px == 0` means failure with `status` as the reason.
#[repr(C)]
pub struct Converted {
    pub status: PxErr,
    pub exact: bool,
    pub px: u64,
}

/// Out-of-crate price conversion (`0x64e4ee8` GOT slot in node #115).
#[inline(never)]
pub fn convert_px(ctx: &PxCtx, asset: usize, px: u64, extra: &PxExtra) -> Converted {
    black_box((ctx, asset, px, extra));
    black_box(Converted { status: PxErr::A, exact: false, px: 0 })
}

/// Payload of the flush marker event (second word 0x8000000000000002 in node #115).
#[repr(u64)]
pub enum Marker {
    Done = 0x8000_0000_0000_0002,
}
