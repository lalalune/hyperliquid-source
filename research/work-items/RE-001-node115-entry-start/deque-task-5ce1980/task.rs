#![no_std]
use core::sync::atomic::{AtomicUsize, Ordering};

#[repr(C)]
pub struct Header {
    state: AtomicUsize,
    opaque: usize,
    ops: *const Ops,
}

#[repr(C)]
struct Ops {
    other: [usize; 2],
    release: unsafe fn(*mut Header),
}

struct State(usize);
impl State {
    fn ref_count(&self) -> usize {
        self.0 >> 6
    }
}

#[repr(transparent)]
pub struct Task(*mut Header);

impl Drop for Task {
    fn drop(&mut self) {
        unsafe {
            let prev = State((*self.0).state.fetch_sub(64, Ordering::AcqRel));
            assert!(prev.ref_count() >= 1);
            if prev.ref_count() == 1 {
                ((*(*self.0).ops).release)(self.0);
            }
        }
    }
}

#[no_mangle]
pub unsafe fn one(slot: *mut Task) {
    core::ptr::drop_in_place(slot);
}

#[no_mangle]
pub unsafe fn queue(q: *mut alloc::collections::VecDeque<Task>) {
    core::ptr::drop_in_place(q);
}
extern crate alloc;

#[cfg(test)]
mod tests {
    use super::*;
    extern crate std;

    unsafe fn released(header: *mut Header) {
        (*header).opaque += 1;
    }

    #[test]
    fn count_boundaries() {
        let ops = Ops { other: [0; 2], release: released };
        for old in [0, 63, 64, 127, 128, usize::MAX] {
            let mut header = Header { state: AtomicUsize::new(old), opaque: 0, ops: &ops };
            let ptr = &mut header as *mut Header;
            let result = std::panic::catch_unwind(|| drop(Task(ptr)));
            assert_eq!(result.is_err(), old < 64);
            assert_eq!(header.opaque, usize::from((64..128).contains(&old)));
            assert_eq!(*header.state.get_mut(), old.wrapping_sub(64));
        }
    }
}
