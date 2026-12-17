//! Exchange state prefixes: perp dex vector, then the spot `Books`.
//! `M` and `L` differ in the vector offset; `M2` is a second type with the `M` layout.
use crate::books::Books;
use crate::books::PerpDex;

macro_rules! exs {
    ($t:ident, $off:expr) => {
        #[repr(C)]
        pub struct $t {
            _p0: [u8; 0x58],
            pub depth: u64,
            _p1: [u8; 0x30],
            pub meta: u64,
            _p2: [u8; $off - 0x98],
            pub perp_dexes: Vec<PerpDex>,
            pub spot: Books,
        }
    };
}
exs!(M, 0x3ac0);
exs!(L, 0x4630);
exs!(M2, 0x3ac0);
