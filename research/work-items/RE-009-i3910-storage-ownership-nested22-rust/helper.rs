// SPDX-License-Identifier: MIT
// Independent reconstruction of the observed #115 0x2311590 contract.
#[repr(C)]
pub struct Metadata { pub callback: Option<unsafe fn(*mut u8)>, pub size: usize, pub align: usize }
#[repr(C)]
pub struct CallbackTable { pub unread: [usize; 4], pub callback: unsafe fn(*mut u8, usize, usize) }
unsafe extern "C" { fn storage_release(p: *mut u8, size: usize, flags: u32); }
struct Release { payload: *mut u8, metadata: *const Metadata }
impl Drop for Release {
    #[inline(always)]
    fn drop(&mut self) { unsafe {
        let size = (*self.metadata).size;
        if size != 0 {
            let align = (*self.metadata).align;
            let flags = if align <= size && align <= 16 { 0 } else { align.trailing_zeros() };
            storage_release(self.payload, size, flags);
        }
    } }
}
// input is aligned/readable for the selected variant. Tags >36 require live
// metadata and payload; tag22 requires a valid nonnull table callback if table
// exists. Release does not unwind. Callback functions may unwind.
#[no_mangle]
pub unsafe fn nested_drop(input: *mut usize) {
    match *input {
        0..=21 | 24..=36 => (),
        22 => {
            let table = *input.add(1) as *const CallbackTable;
            if !table.is_null() {
                ((*table).callback)(input.add(4).cast(), *input.add(2), *input.add(3));
            }
        }
        23 => {
            let size = *input.add(1);
            if (size as isize) > 0 { storage_release(*input.add(2) as *mut u8, size, 0); }
        }
        _ => {
            let release = Release { payload: *input.add(1) as *mut u8, metadata: *input.add(2) as *const Metadata };
            if let Some(callback) = (*release.metadata).callback { callback(release.payload); }
            drop(release);
        }
    }
}
