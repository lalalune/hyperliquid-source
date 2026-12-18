// Static layout probe. Only the size and alignment of the key and success value matter.
include!("allocator.rs");
mod rowerror;
use rowerror::{release_error, Error};
use std::mem::ManuallyDrop;

#[repr(C)]
struct Row([u64; 7], Result<[u64; 4], OwnedError>);

struct OwnedError(ManuallyDrop<Error>);

impl Drop for OwnedError {
    #[inline(always)]
    fn drop(&mut self) {
        // This wrapper owns the payload and is its only drop site.
        unsafe { release_error(&mut *self.0) }
    }
}

const _: () = assert!(std::mem::size_of::<Row>() == 96);

// Retain the compiler's IntoIter destructor. The caller transfers ownership.
#[no_mangle]
fn release(rows: std::vec::IntoIter<Row>) {
    drop(rows)
}
