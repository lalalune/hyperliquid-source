//! Ordered checks and result handling around the #115 wallet.rs:38 call.
//!
//! The caller supplies the two fields read from the request. Their offsets
//! vary across specializations. Names refer to the observed comparisons.
//! Preparation, the wallet operation and error cleanup are independent inputs.

use core::fmt::Debug;

#[derive(Debug, Clone, Copy)]
pub struct Fields<'a> {
    pub marker: u8,
    pub number: &'a u64,
}

/// The middle word is skipped in all observed paths.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct Context {
    pub first: u64,
    pub reserved: u64,
    pub number: u64,
    pub flags: u8,
}

/// Tags passed to the shared cleanup call on the four early exits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u16)]
pub enum Rejection {
    MarkerMismatch = 147,
    LowBitSet = 21,
    NumberMismatch = 96,
    NonzeroFirstWord = 144,
}

/// A zero tag leaves the previous contents of the payload storage untouched.
#[repr(C)]
pub struct Slot<T> {
    pub present: u64,
    pub payload: T,
}

/// Stop at the first failing check. Construct the rejection before clearing
/// the tag, then drop it. On success, publish the tag only after the writer
/// returns. As in the observed callers, a preparation error panics.
#[inline(always)]
pub fn checked_result<T, E: Debug, R>(
    out: &mut Slot<T>,
    fields: Fields<'_>,
    expected: u8,
    ctx: &Context,
    prepare: impl FnOnce() -> Result<[u8; 32], E>,
    write: impl FnOnce(&mut T, &[u8; 32]),
    rejection: impl FnOnce(Rejection) -> R,
) {
    let reason = if expected != fields.marker {
        Rejection::MarkerMismatch
    } else if ctx.flags & 1 != 0 {
        Rejection::LowBitSet
    } else if ctx.number != *fields.number {
        Rejection::NumberMismatch
    } else if ctx.first != 0 {
        Rejection::NonzeroFirstWord
    } else {
        write(&mut out.payload, &prepare().unwrap());
        out.present = 1;
        return;
    };
    let _error = rejection(reason);
    out.present = 0;
}
