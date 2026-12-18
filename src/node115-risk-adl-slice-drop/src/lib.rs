//! Node #115 0x3da3bd0: slice element destruction; external destructor remains a boundary.
//! Entry and View are observed-layout stand-ins, not recovered source type names.
#[repr(C)]
pub struct Entry { words: [u64;81] }
unsafe extern "C" { fn entry_drop(p: *mut Entry); }
impl Drop for Entry { fn drop(&mut self) { unsafe { entry_drop(self) } } }
#[repr(C)]
pub struct View { capacity: usize, ptr: *mut Entry, len: usize }
#[no_mangle]
pub unsafe fn drop_elements(v: &mut View) {
 std::ptr::drop_in_place(std::ptr::slice_from_raw_parts_mut(v.ptr, v.len));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    static VISITS: Mutex<Vec<usize>> = Mutex::new(Vec::new());
    #[export_name = "entry_drop"]
    extern "C" fn observe(p: *mut Entry) { VISITS.lock().unwrap().push(p as usize); }
    #[test]
    fn empty_and_three_elements_preserve_storage() {
        assert_eq!(std::mem::size_of::<Entry>(), 648);
        assert_eq!(std::mem::offset_of!(View, ptr), 8);
        assert_eq!(std::mem::offset_of!(View, len), 16);
        let mut storage = std::mem::ManuallyDrop::new([
            Entry { words: [1;81] }, Entry { words: [2;81] }, Entry { words: [3;81] }
        ]);
        let ptr = storage.as_mut_ptr();
        let mut v = View { capacity: 3, ptr, len: 0 };
        unsafe { drop_elements(&mut v); }
        assert!(VISITS.lock().unwrap().is_empty());
        v.len = 3;
        unsafe { drop_elements(&mut v); }
        assert_eq!(*VISITS.lock().unwrap(), vec![ptr as usize, ptr as usize + 648, ptr as usize + 1296]);
        assert_eq!((v.capacity, v.ptr, v.len), (3, ptr, 3));
        assert_eq!(storage[2].words[80], 3);
    }
}
