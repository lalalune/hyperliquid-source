// SPDX-License-Identifier: MIT
//! Stand-in for the parts of the l1 crate that live in other codegen units than the two compared functions. Nothing here
//! is marked #[inline], so these functions are inlined only during ThinLTO.
pub mod fills;
pub mod perp_meta;
pub mod qtys;
pub mod spot_meta;

/// Powers of ten as f64 (node 115 table 0x91b7c0).
pub const POW10: [f64; 256] = {
    let mut t = [1.0f64; 256];
    let mut i = 1;
    while i < 256 {
        t[i] = t[i - 1] * 10.0;
        i += 1;
    }
    t
};
