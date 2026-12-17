use node115_tagged_count::tagged_count;

/// First dispatch in the two #115 copy callers at 0x2afcf40 and 0x2afd080.
/// This describes the branch taken, without allocating or advancing a buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CopyDispatch {
    OutOfBounds { requested: u64, remaining: u64 },
    LengthOverflow,
    Empty,
    Allocate,
}

/// Project the caller's decision for a stable receiver. The unsigned bounds
/// check precedes the signed allocation limit, even for high-bit requests.
pub const fn copy_dispatch(
    tag: u64,
    left: u64,
    right: u64,
    cap: u64,
    requested: u64,
) -> CopyDispatch {
    let remaining = tagged_count(tag, left, right, cap);
    if requested > remaining {
        CopyDispatch::OutOfBounds {
            requested,
            remaining,
        }
    } else if requested > i64::MAX as u64 {
        CopyDispatch::LengthOverflow
    } else if requested == 0 {
        CopyDispatch::Empty
    } else {
        CopyDispatch::Allocate
    }
}
