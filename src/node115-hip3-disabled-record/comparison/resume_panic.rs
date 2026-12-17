#![forbid(unsafe_code)]
use std::fmt::Debug;

/// Preserve the failing clearinghouse lookup as the panic location.
#[track_caller]
#[cold]
#[inline(never)]
pub fn fail(prefix: Prefix<'_>, error: &dyn Debug) -> ! {
    panic!("{prefix}: {error:?}")
}

/// String display at the prefix argument boundary.
#[repr(transparent)]
pub struct Prefix<'a>(pub &'a str);

impl std::fmt::Display for Prefix<'_> {
    #[inline]
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.pad(self.0)
    }
}
