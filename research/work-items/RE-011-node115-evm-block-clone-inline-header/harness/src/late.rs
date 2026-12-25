//! Not part of the comparison. Names `dead_header` from another codegen unit, so that it is not
//! dropped before link time.
use alloy_consensus::Header;

#[inline(never)]
pub fn touch(n: usize) -> usize {
    let user: fn(&Header) -> Header = super::dead_header;
    core::mem::size_of_val(&user) + n
}
