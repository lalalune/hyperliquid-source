//! Independent TCP sender workspace using the public compression plan.
use node115_tcp_compression_plan::{Codec, CompressionPlan, Error, Frame};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncodeError {
    AllocationFailed { bytes: u64, align: u64 },
    Finish(Error),
}

/// Allocate the prefixed output, then the dictionary, and run the codec.
/// The allocator supplies initialized byte storage of the requested size
/// and alignment (or None). The codec captures the planned input and sees
/// only the sink after the prefix and the temporary dictionary. Its byte
/// count starts at zero. Native allocation failure is projected to Err.
pub fn encode_with<B: AsMut<[u8]>>(
    plan: CompressionPlan,
    mut allocate: impl FnMut(u64, u64) -> Option<B>,
    encode: impl FnOnce(Codec, &mut [u8], &mut [u8]) -> (u64, u64),
    shrink: impl FnOnce(B, u64) -> Option<B>,
    report: impl FnOnce(u64, u64),
) -> Result<(Frame, B), EncodeError> {
    let mut request =
        |bytes, align| allocate(bytes, align).ok_or(EncodeError::AllocationFailed { bytes, align });
    let mut output = request(plan.allocation_bytes(), 1)?;
    let (prefix, sink) = output.as_mut().split_at_mut(4);
    prefix.copy_from_slice(&plan.inner_prefix());
    let align = match plan.codec() {
        Codec::SmallTable => 2,
        Codec::LargeTable => 4,
    };
    let mut scratch = request(plan.scratch_bytes(), align)?;
    let (tag, written) = encode(plan.codec(), sink, scratch.as_mut());
    drop(scratch);
    plan.finish_buffer(tag, written, output, shrink, report)
        .map_err(EncodeError::Finish)
}
