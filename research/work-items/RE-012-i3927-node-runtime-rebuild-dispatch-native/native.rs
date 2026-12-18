// MIT. Independently authored from #115 dispatcher instructions and LSDA.
use std::sync::atomic::{fence, AtomicU64, Ordering};
unsafe extern "C-unwind" {
    fn connect(p: *mut u8);
    fn send(p: *mut u8);
    fn header(p: *mut u8);
    fn body(p: *mut u8);
    fn stream(p: *mut u8);
    fn timer(p: *mut u8);
    fn driver_a(p: *mut u8);
    fn driver_d(p: *mut u8);
}
unsafe extern "C" {
    fn release(p: usize, capacity: usize, flags: usize);
}
unsafe fn word(p: *mut u8, offset: usize) -> usize {
    p.add(offset).cast::<usize>().read_unaligned()
}
struct Clear(*mut u8);
impl Drop for Clear {
    fn drop(&mut self) {
        unsafe { self.0.write(0) }
    }
}
struct Stream(*mut u8);
impl Drop for Stream {
    fn drop(&mut self) {
        unsafe {
            stream(self.0.add(0xd8));
            self.0.add(0x17c).write(0);
        }
    }
}
impl Stream {
    unsafe fn finish(self) {
        let p = self.0;
        std::mem::forget(self);
        let _clear = Clear(p.add(0x17c));
        stream(p.add(0xd8));
    }
}
struct Buffer(*mut u8, usize);
impl Drop for Buffer {
    fn drop(&mut self) {
        unsafe {
            let capacity = word(self.0, self.1);
            if capacity != 0 {
                release(word(self.0, self.1 + 8), capacity, 0);
            }
        }
    }
}
struct Timer(*mut u8);
impl Drop for Timer {
    fn drop(&mut self) {
        unsafe { timer(self.0) }
    }
}
/// Requires initialized storage through +0x4d8; active reference is aligned,
/// valid AtomicU64. Helpers obey the recorded ABI and release cannot unwind.
#[no_mangle]
pub unsafe extern "C-unwind" fn cancel_native(p: *mut u8) {
    match p.add(0x17e).read() {
        3 => connect(p.add(0x188)),
        4 => {
            let stream_guard = Stream(p);
            if p.add(0x4d8).read() == 3 {
                let _buffer = Buffer(p, 0x198);
                send(p.add(0x1b0));
            }
            stream_guard.finish();
        }
        5 => {
            let stream_guard = Stream(p);
            if p.add(0x401).read() == 3 {
                match p.add(0x200).read() {
                    3 => header(p.add(0x208)),
                    5 => {
                        let _clear = Clear(p.add(0x201));
                        let _buffer = Buffer(p, 0x218);
                        body(p.add(0x240));
                    }
                    _ => (),
                }
            }
            stream_guard.finish();
        }
        6 => {
            if p.add(0x218).read() == 3 && p.add(0x210).read() == 3 {
                let _timer = Timer(p.add(0x1b0));
                let reference = &*(word(p, 0x1a8) as *const AtomicU64);
                if reference.fetch_sub(1, Ordering::Release) == 1 {
                    fence(Ordering::Acquire);
                    if p.add(0x1a0).read() == 0 {
                        driver_a(p.add(0x1a8));
                    } else {
                        driver_d(p.add(0x1a8));
                    }
                }
            }
        }
        _ => (),
    }
}
