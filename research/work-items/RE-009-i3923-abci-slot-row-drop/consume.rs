use rows18::{Entry, Value};
use std::mem::ManuallyDrop;

#[repr(transparent)]
struct Owned(ManuallyDrop<ScanError>);

impl Drop for Owned {
    #[inline(always)]
    fn drop(&mut self) {
        // The sole owner delegates destruction once. ManuallyDrop prevents
        // running the field destructor a second time on return or unwind.
        unsafe { release(&mut *self.0) }
    }
}

unsafe fn release(e: *mut ScanError) {
    std::ptr::drop_in_place(e)
}

fn consume(rows: Vec<Row>) -> Vec<Entry<Owned>> {
    const {
        assert!(size_of::<Row>() == 96 && size_of::<Entry<Owned>>() == 96);
        assert!(align_of::<Row>() == 8 && align_of::<Entry<Owned>>() == 8);
        assert!(std::mem::offset_of!(Row, 1) == 56);
        assert!(std::mem::offset_of!(Entry<Owned>, 1) == 56);
    }
    let (ptr, len, cap) = rows.into_raw_parts();
    // Entry is repr(C), Value is repr(C, u64), and both Owned and
    // ManuallyDrop are transparent over the live error. The tags, active
    // fields, allocator, length, capacity and alignment are unchanged.
    // Ownership moves to the iterator without moving any payload.
    unsafe { Vec::from_raw_parts(ptr.cast(), len, cap) }
}

#[inline]
fn convert<V, E, F: FnOnce(E) -> ScanError>(r: Result<V, E>, f: F) -> Value<V, ScanError> {
    match r {
        Ok(v) => Value::Present(v),
        Err(e) => Value::Failed(f(e)),
    }
}
