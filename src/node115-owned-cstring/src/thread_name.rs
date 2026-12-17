//! Owned thread-name conversion at #115 0x5ca5760.
//! Expose the error payload before the native panic for offline callers.
extern crate alloc;
use alloc::{boxed::Box, string::String};
use node115_owned_cstring::Error;

/// Consume the original allocation. The returned length includes the NUL.
/// Growth failure is projected to Allocation as in the slice converter.
/// Shrinking via into_boxed_slice retains the allocator's fatal OOM policy.
pub fn thread_name(name: String) -> Result<Box<[u8]>, Error> {
    let mut bytes = name.into_bytes();
    if let Some(position) = bytes.iter().position(|&b| b == 0) {
        return Err(Error::InteriorNul { position, bytes });
    }
    if bytes.len() == bytes.capacity() {
        bytes.try_reserve_exact(1).map_err(|_| Error::Allocation)?;
    }
    bytes.push(0);
    Ok(bytes.into_boxed_slice())
}
