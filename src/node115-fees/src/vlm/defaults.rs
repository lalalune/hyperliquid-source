//! Initialized miss records for the #115 single-user volume fold.
//! Prefixes and the perp suffix are opaque storage, not owned pointers.
//! Only the two volume lanes have inferred field names.

#[repr(C)]
pub struct SpotDefault {
    first: [u64; 4],
    second: [u64; 4],
    pub scaled: u64,
    pub raw: u64,
}

#[repr(C)]
pub struct PerpDefault {
    first: [u64; 5],
    second: [u64; 5],
    pub scaled: u64,
    pub raw: u64,
    suffix: u64,
    parameter: u64,
    tag: u32,
}

/// Successful initializer at 0x3d25c00, referenced by 0x64fd958.
#[inline(never)]
pub fn spot_default() -> SpotDefault {
    let empty = [0, 8, 0, 0];
    SpotDefault {
        first: empty,
        second: empty,
        scaled: 0,
        raw: 0,
    }
}

/// Successful initializer at 0x44e9f40, referenced by 0x64fda80.
/// The last four bytes are padding and have no specified value.
#[inline(never)]
pub fn perp_default() -> PerpDefault {
    let empty = [0, 8, 0, 0, 0];
    PerpDefault {
        first: empty,
        second: empty,
        scaled: 0,
        raw: 0,
        suffix: 0,
        parameter: 0xf6401a,
        tag: 0,
    }
}
