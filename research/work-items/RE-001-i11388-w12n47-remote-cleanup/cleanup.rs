// SPDX-License-Identifier: MIT
// Independently authored from the pinned machine-code field accesses.
#[repr(C)]
pub struct RemoteStorage {
    pub text_capacity: usize,
    pub text_pointer: *mut u8,
    pub text_length: usize,
    pub timeout: [u8; 16],
    pub selected_address: [u8; 32],
    pub addresses_pointer: *mut u8,
    pub addresses_current: *mut u8,
    pub addresses_capacity: usize,
    pub addresses_end: *mut u8,
}
unsafe extern "C" {
    fn release_allocation(pointer: *mut u8, size: usize, flags: i32);
}
// Preconditions: valid initialized descriptor, live uniquely owned allocations,
// address capacity <= isize::MAX / 32. Helper must not unwind.
// This is a cleanup ABI model, not a public Rust owning container.
#[no_mangle]
pub unsafe fn remote_cleanup(storage: &mut RemoteStorage) {
    if storage.addresses_capacity != 0 {
        release_allocation(storage.addresses_pointer,
                           storage.addresses_capacity.wrapping_mul(32), 0);
    }
    if storage.text_capacity != 0 {
        release_allocation(storage.text_pointer, storage.text_capacity, 0);
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    static EVENTS: Mutex<Vec<(usize, usize, i32)>> = Mutex::new(Vec::new());
    #[export_name = "release_allocation"]
    extern "C" fn record(pointer: *mut u8, size: usize, flags: i32) {
        EVENTS.lock().unwrap().push((pointer as usize, size, flags));
    }
    #[test]
    fn target_grounded_boundaries_and_order() {
        assert_eq!(std::mem::size_of::<RemoteStorage>(), 104);
        assert_eq!(std::mem::offset_of!(RemoteStorage, addresses_pointer), 72);
        assert_eq!(std::mem::offset_of!(RemoteStorage, addresses_capacity), 88);
        for tc in [0, 1, 31, isize::MAX as usize] {
            for ac in [0, 1, 2, (isize::MAX as usize) / 32] {
                for cursor in [0, 1, 32, 4096] {
                    let mut s = RemoteStorage {
                        text_capacity: tc, text_pointer: 0x1110usize as *mut u8,
                        text_length: 0, timeout: [0xff;16], selected_address: [0xff;32],
                        addresses_pointer: 0x2220usize as *mut u8,
                        addresses_current: cursor as *mut u8, addresses_capacity: ac,
                        addresses_end: cursor as *mut u8,
                    };
                    EVENTS.lock().unwrap().clear();
                    unsafe { remote_cleanup(&mut s); }
                    let mut want = Vec::new();
                    if ac > 0 { want.push((0x2220, ac * 32, 0)); }
                    if tc > 0 { want.push((0x1110, tc, 0)); }
                    assert_eq!(*EVENTS.lock().unwrap(), want);
                    assert_eq!(s.addresses_capacity, ac);
                    assert_eq!(s.text_capacity, tc);
                }
            }
        }
    }
}
