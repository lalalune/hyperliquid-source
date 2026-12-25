use std::sync::atomic::{AtomicUsize, Ordering::*};

type Count = *const AtomicUsize;
#[repr(C)]
pub struct Thread(Count, Packet, usize);
#[repr(transparent)]
struct Packet(Count);

#[cfg(not(test))]
extern "C" {
    fn pthread_detach(id: usize) -> i32;
}
#[cfg(not(test))]
extern "C-unwind" {
    fn first(p: *mut Thread);
    fn second(p: *mut Packet);
}

unsafe fn final_ref(p: Count) -> bool {
    if (*p).fetch_sub(1, Release) != 1 {
        return false;
    }
    std::sync::atomic::fence(Acquire);
    true
}
impl Drop for Packet {
    fn drop(&mut self) {
        unsafe {
            if final_ref(self.0) {
                second(self)
            }
        }
    }
}
impl Drop for Thread {
    fn drop(&mut self) {
        unsafe {
            let p = self.0;
            pthread_detach(self.2);
            if final_ref(p) {
                first(self)
            }
        }
    }
}
/// # Safety
/// A nonempty slot owns both live references and the native handle.
#[no_mangle]
pub unsafe fn cleanup(p: *mut Thread) {
    if !(*p).0.is_null() {
        p.drop_in_place()
    }
}

#[cfg(test)]
use std::sync::Mutex;
#[cfg(test)]
static EVENTS: Mutex<Vec<usize>> = Mutex::new(Vec::new());
#[cfg(test)]
fn pthread_detach(id: usize) -> i32 {
    EVENTS.lock().unwrap().push(id);
    -1
}
#[cfg(test)]
fn first(_: *mut Thread) {
    EVENTS.lock().unwrap().push(1);
    if EVENTS.lock().unwrap()[0] == 99 {
        panic!("first")
    }
}
#[cfg(test)]
fn second(_: *mut Packet) {
    EVENTS.lock().unwrap().push(2);
}
#[test]
fn transitions() {
    for (a, b, id, want) in [
        (0, 0, 42, vec![]),
        (2, 2, 42, vec![42]),
        (1, 2, 42, vec![42, 1]),
        (2, 1, 42, vec![42, 2]),
        (1, 1, 42, vec![42, 1, 2]),
        (1, 1, 99, vec![99, 1, 2]),
        (1, 2, 99, vec![99, 1]),
    ] {
        let x = AtomicUsize::new(a);
        let y = AtomicUsize::new(b);
        let mut value = std::mem::ManuallyDrop::new(Thread(
            if a == 0 { std::ptr::null() } else { &x },
            Packet(&y),
            id,
        ));
        let error = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| unsafe {
            cleanup(&mut *value)
        }))
        .is_err();
        assert_eq!(error, id == 99);
        assert_eq!(std::mem::take(&mut *EVENTS.lock().unwrap()), want);
        assert_eq!(
            (x.load(Relaxed), y.load(Relaxed)),
            (a.saturating_sub(1), b.saturating_sub(1))
        );
    }
}
