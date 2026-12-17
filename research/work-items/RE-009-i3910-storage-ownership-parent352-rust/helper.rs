// SPDX-License-Identifier: MIT
// Independent #115 parent cleanup; concrete enum identity remains unknown.
#[repr(C)]
pub struct Metadata {
    pub callback: Option<unsafe fn(*mut u8)>,
    pub size: usize,
    pub align: usize,
}
unsafe extern "C" { fn storage_release(p: *mut u8, size: usize, flags: u32); }
unsafe extern "Rust" { fn nested_cleanup(p: *const usize); }
struct Cleanup { payload: *mut u8, metadata: *const Metadata }
impl Drop for Cleanup {
    #[inline(always)]
    fn drop(&mut self) { unsafe {
        let size = (*self.metadata).size;
        if size != 0 {
            let align = (*self.metadata).align;
            let flags = if align <= size && align <= 16 { 0 } else { align.trailing_zeros() };
            storage_release(self.payload, size, flags);
        }
    }}
}
#[inline(always)]
unsafe fn dynamic(payload: usize, metadata: usize) {
    let guard = Cleanup { payload: payload as *mut u8, metadata: metadata as *const Metadata };
    if let Some(callback) = (*guard.metadata).callback { callback(guard.payload); }
    drop(guard);
}
// Selected fields must be readable/aligned; metadata and callbacks must be live.
// Release does not unwind; dynamic and nested callbacks may unwind.
#[no_mangle]
pub unsafe fn parent_cleanup(p: *const usize) {
    match *(p as *const u8) {
        3 => {
            let q = *p.add(2);
            if q < 38 || q == 49 { nested_cleanup(p.add(2)); }
            else if q > 50 { dynamic(*p.add(3), *p.add(4)); }
        }
        15 => nested_cleanup(p.add(2)),
        21 | 27 | 29 | 30 => {
            let size = *p.add(1);
            if size != 0 { storage_release(*p.add(2) as *mut u8, size, 0); }
        }
        31 => {
            let size = *p.add(2);
            if size != 0 { storage_release(*p.add(3) as *mut u8, size, 0); }
        }
        34 => {
            let first_size = *p.add(6);
            if (first_size as isize) > 0 { storage_release(*p.add(7) as *mut u8, first_size, 0); }
            let selector = *p.add(3);
            if selector != 0 && selector != 2 {
                let size = *p.add(5);
                if size != 0 { storage_release(*p.add(4) as *mut u8, size, 0); }
            }
        }
        36..=255 => dynamic(*p.add(1), *p.add(2)),
        _ => (),
    }
}
