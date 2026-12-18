// MIT. Independently authored from the reviewed #115 caller/layout/CFG.
#[repr(C)]
pub struct Payload { pub capacity: usize, pub pointer: *mut u8, pub length: usize }
unsafe extern "C" { fn release_payload(pointer: *mut u8, size: usize, flags: usize); }
impl Drop for Payload {
    fn drop(&mut self) {
        if self.capacity != 0 {
            unsafe { release_payload(self.pointer, self.capacity * 72, 0); }
        }
    }
}
#[repr(C)]
pub struct Record { pub key: [u8; 20], pub payload: Payload }
#[repr(C)]
pub struct Header { pub capacity: usize, pub pointer: *mut Record, pub length: usize }
// Valid initialized allocation with length <= capacity; each nested allocation
// is uniquely owned. release_payload must not unwind. The outer allocation is
// retained. This function deduplicates adjacent runs; it does not sort.
#[no_mangle]
pub extern "C" fn retain_last_in_run(records: &mut Vec<Record>) {
    records.dedup_by(|later, earlier| {
        if later.key == earlier.key {
            std::mem::swap(later, earlier);
            true
        } else { false }
    });
}
