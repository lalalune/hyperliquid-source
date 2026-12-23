// #115 0x2ac0140. Standalone comparison view of the future at parent +0x128.
// Only initialized synthetic records are supported. Inactive native storage
// may be uninitialized and must never be cast to this type.
use std::sync::atomic::{AtomicU64, Ordering};

#[repr(C)]
pub struct Task {
    state: AtomicU64,
    unknown: u64,
    table: *const [unsafe fn(&Task); 5],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Buffer {
    capacity: usize,
    data: *mut u8,
    length: usize,
}

unsafe extern "C" {
    fn release(data: *mut u8, capacity: usize, flags: u32);
}

struct Guard<'a>(&'a Buffer);

impl Drop for Guard<'_> {
    fn drop(&mut self) {
        if self.0.capacity != 0 {
            // The comparison harness supplies the non-unwinding release hook.
            unsafe { release(self.0.data, self.0.capacity, 0) }
        }
    }
}

#[repr(C)]
pub struct Receive {
    initial: Buffer,
    gap18: u64,
    retained: Buffer,
    gap38: [u64; 2],
    nested: Buffer,
    gap60: [u64; 5],
    task: *const Task,
    inner: u8,
    gap91: [u8; 7],
    middle: u8,
    gap99: [u8; 7],
    outer: u8,
}

/// # Safety
/// Consume live buffers once with a matching release hook. In the triple
/// suspended state the task, table and slot 4 must be valid through dispatch.
/// The fallback must respect the shared borrow and may unwind.
#[unsafe(no_mangle)]
pub unsafe fn drop_receive(x: &Receive) {
    match x.outer {
        0 => drop(Guard(&x.initial)),
        3 => {
            let _retained = Guard(&x.retained);
            if x.middle == 3 {
                match x.inner {
                    0 => drop(Guard(&x.nested)),
                    3 => unsafe {
                        let task = &*x.task;
                        if task
                            .state
                            .compare_exchange(0xcc, 0x84, Ordering::AcqRel, Ordering::Acquire)
                            .is_err()
                        {
                            ((*task.table)[4])(task);
                        }
                    },
                    _ => {}
                }
            }
        }
        _ => {}
    }
}
