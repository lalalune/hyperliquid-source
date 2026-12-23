// SPDX-License-Identifier: MIT
// RE-001-node115-p06-millis-error: node115-base from_unix_millis behind the shared Error of RE-001-i3925-vaults-error-drop.
mod galloc {
    #[global_allocator]
    static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
}

// The 418-variant, 112-byte Error layout of RE-005 / RE-001-i3925-vaults-error-drop, unchanged.
include!("tags.rs");

use node115_base::time::NaiveDateTime;

// As in RE-001-i3925-vaults-error-drop, the Error drop is referenced, which keeps it out of line.
#[no_mangle]
pub fn error_drop() -> unsafe fn(*mut Error) {
    std::ptr::drop_in_place
}

// #115 0x3d4f490 stores tag 0x89 (variant 137, an anyhow::Error) when from_unix_millis fails.
impl From<anyhow::Error> for Error {
    fn from(e: anyhow::Error) -> Self {
        Error::E137(e)
    }
}

// The ? form. map_err(Error::E137) gives 243 bytes with the 12-byte Ok copy split 8+4 (README).
#[inline(never)]
pub fn millis_time(ms: u64) -> Result<NaiveDateTime, Error> {
    Ok(node115_base::time::from_unix_millis(ms)?)
}

// #115 calls 0x3d4f490 through a GOT slot; the address is taken here so the function stays out of line.
#[no_mangle]
pub fn keep() -> fn(u64) -> Result<NaiveDateTime, Error> {
    millis_time
}
