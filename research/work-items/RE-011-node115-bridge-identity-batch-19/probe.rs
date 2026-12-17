//! Instance of the member comparison 0x392b930.
//! The row type is bridge::finalize_set::members. Nothing here is executed.
use bridge::finalize_set::members::Members;

/// The comparison itself, without a wrapper.
#[no_mangle]
pub static MEMBERS_EQUAL: fn(&Members, &Members) -> bool = <Members as PartialEq>::eq;

/// Another user of the set. Without it rustc lays the descent out differently
/// and the body has 1196 bytes.
#[no_mangle]
pub static MEMBERS_CLONE: fn(&Members) -> Members = <Members as Clone>::clone;
