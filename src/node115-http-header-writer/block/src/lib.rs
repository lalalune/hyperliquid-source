//! Logical output of the node #115 original-case call and its CRLF continuation.
#![no_std]
#![forbid(unsafe_code)]

use node115_http_header_writer::append;
pub use node115_http_header_writer::{Error, Group, Map, Name};

/// Append header lines and one final blank line, including for an empty map.
/// On failure the entire buffer is unchanged. Capacity includes the prefix
/// and delimiter. This fixed-buffer policy replaces native vector growth.
pub fn append_block(
    primary: &[Group<'_>],
    spelling: &[Group<'_>],
    capitalize: bool,
    output: &mut [u8],
    used: usize,
) -> Result<usize, Error> {
    if used > output.len() {
        return Err(Error::UsedBounds);
    }
    let delimiter = b"\r\n";
    // Preserve the prefix even if the delimiter alone will not fit. In that
    // case append has zero writable bytes and can only succeed for zero lines.
    let limit = used.max(output.len().saturating_sub(delimiter.len()));
    let end = match append(primary, spelling, capitalize, &mut output[..limit], used) {
        Ok(end) => end,
        Err(Error::Capacity { required }) => required,
        Err(error) => return Err(error),
    };
    let required = end + delimiter.len(); // append bounds end by isize::MAX
    if required > isize::MAX as usize {
        return Err(Error::LengthOverflow);
    }
    if required > output.len() {
        return Err(Error::Capacity { required });
    }
    output[end..required].copy_from_slice(delimiter);
    Ok(required)
}
