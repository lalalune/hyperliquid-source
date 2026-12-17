unsafe extern "C" {
    fn free_topics(ptr: usize, bytes: usize, flags: u32);
}
#[repr(C)]
pub struct Operations {
    prefix: [usize; 4],
    drop_data: unsafe extern "C" fn(*mut u8, usize, usize),
}
#[repr(C)]
pub struct Log {
    topics: [usize; 3],
    ops: *const Operations,
    data: usize,
    length: usize,
    tail: [u8; 32],
}
/// # Safety
/// Requires a live, exclusively owned log, a valid dispatch table and a
/// compatible topic allocator. The callbacks must return without unwinding.
/// The caller must not reuse the consumed resources.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn release_log(log: *mut Log) {
    unsafe {
        let cap = (*log).topics[0];
        if cap != 0 {
            free_topics((*log).topics[1], cap.wrapping_mul(32), 0);
        }
        ((*(*log).ops).drop_data)((*log).tail.as_mut_ptr(), (*log).data, (*log).length);
    }
}
