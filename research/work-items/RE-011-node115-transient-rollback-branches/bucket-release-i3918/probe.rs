// Object only. No allocator is linked or called.
unsafe extern "C" {
    fn _rjem_sdallocx(base: usize, bytes: usize, flags: u32);
}
#[unsafe(no_mangle)]
pub unsafe fn release(row: &[usize; 8]) {
    if let Some(r) = model::rehash::release::slot_release(row[3], row[4]) {
        unsafe { _rjem_sdallocx(r.base, r.bytes, r.flags) }
    }
}
