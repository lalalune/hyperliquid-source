/// Dispatch a single operation as at #115 base/src/u.rs:531.
/// Mode zero bypasses the runtime entirely. Pass `tokio::task::block_in_place`
/// for the runtime adapter. It may reject a nonzero mode before starting work.
#[inline]
pub fn run_maybe_blocking<T, W: FnOnce() -> T>(
    work: W,
    mode: u32,
    block_in_place: impl FnOnce(W) -> T,
) -> T {
    if mode == 0 {
        work()
    } else {
        block_in_place(work)
    }
}
