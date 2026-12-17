//! Stand-in for the foundation function at `0x1560a40`; only its call boundary is compared.
#![forbid(unsafe_code)]
use std::sync::LazyLock;

static SUMMARY: LazyLock<(u64, u64)> = LazyLock::new(|| {
    let count = std::env::args().count() as u64;
    (count, count + 1)
});

#[inline(never)]
pub fn argument_summary() -> (u64, u64) {
    *SUMMARY
}
