// Isolate the ABI boundary from ThinLTO. libc free needs neither hint.
extern "C" {
    fn free(ptr: *mut u8);
}

#[no_mangle]
pub unsafe extern "C" fn release_sized(ptr: *mut u8, _size: usize, _flag: u32) {
    free(ptr)
}
