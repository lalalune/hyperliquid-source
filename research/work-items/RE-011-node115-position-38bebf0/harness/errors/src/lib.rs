//! Stand-in for the crate that owns the node error to message conversion (drop glue copy 0x3d57b80).
use up::E;
pub struct Msg(pub String);
impl From<E> for Msg {
    fn from(e: E) -> Msg { Msg(describe(&e, false)) }
}
#[inline(never)]
fn describe(e: &E, verbose: bool) -> String { format!("{e:?}{verbose}") }

/// Second owner of this crate drop glue copy, so the copy stays a shared out-of-line function.
#[inline(never)]
pub fn discard(e: up::E) { drop(e) }

/// Exported entry so describe has a second caller with a non-constant flag.
#[inline(never)]
pub fn describe_with(e: &E, verbose: bool) -> String { describe(e, verbose) }
