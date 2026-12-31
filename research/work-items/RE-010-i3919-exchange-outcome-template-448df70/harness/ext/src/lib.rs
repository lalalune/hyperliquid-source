#![forbid(unsafe_code)]

/// Cross-crate drop stand-in for non-trivial error variants whose destructors
/// live outside the caller's codegen unit.
pub struct OpaqueDrop(pub u64);

impl Drop for OpaqueDrop {
    #[inline(never)]
    fn drop(&mut self) {
        std::hint::black_box(self);
    }
}
