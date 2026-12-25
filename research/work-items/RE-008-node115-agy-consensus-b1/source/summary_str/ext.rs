//! Stand-in upstream types for node #115 summary-to-JSON-string helper (`0x57e8870`). MIT.
use std::fmt;
use std::hint::black_box;

#[repr(C)]
pub struct Summary([u64; 31]);

#[inline(never)]
pub fn get_summary() -> Summary {
    black_box(Summary([0u64; 31]))
}

#[inline(never)]
pub fn fmt_val(v: *const u8, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    black_box((v, f));
    if black_box(false) { Err(fmt::Error) } else { Ok(()) }
}
