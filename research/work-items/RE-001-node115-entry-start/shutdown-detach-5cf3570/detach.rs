// Reuse the earlier independent Thread layout and synthetic callbacks.
include!("../driver-thread-5ce7c90/thread.rs");

#[repr(C)]
pub struct Moved(Count, Packet, usize);
impl Drop for Moved {
    fn drop(&mut self) {
        unsafe {
            pthread_detach(self.2);
            if final_ref(self.0) {
                first((self as *mut Self).cast())
            }
        }
    }
}

/// # Safety
/// The caller has already excluded the null niche and transfers ownership.
#[no_mangle]
pub unsafe fn detach(slot: *mut Moved) {
    slot.drop_in_place()
}

#[test]
fn moved_handle() {
    for count in [1, 2, usize::MAX / 2] {
        for packet in [1, 2, usize::MAX / 2] {
            for id in [42, 99] {
                let x = AtomicUsize::new(count);
                let y = AtomicUsize::new(packet);
                let mut t = std::mem::ManuallyDrop::new(Moved(&x, Packet(&y), id));
                let error = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| unsafe {
                    detach(&mut *t)
                }));
                assert_eq!(error.is_err(), id == 99 && count == 1);
                let mut events = vec![id];
                if count == 1 {
                    events.push(1)
                }
                if packet == 1 {
                    events.push(2)
                }
                assert_eq!(std::mem::take(&mut *EVENTS.lock().unwrap()), events);
                assert_eq!((x.load(Relaxed), y.load(Relaxed)), (count - 1, packet - 1));
            }
        }
    }
}
