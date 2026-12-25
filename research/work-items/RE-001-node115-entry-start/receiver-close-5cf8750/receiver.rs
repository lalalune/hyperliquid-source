use std::sync::atomic::{AtomicUsize, Ordering::*};
type Ptr = *mut usize;
type Method = unsafe extern "C-unwind" fn(usize);
#[cfg(not(test))]
extern "C-unwind" {
    fn finish(slot: *const Ptr);
}
#[repr(transparent)]
pub struct Receiver(pub Handle);
impl Drop for Receiver {
    fn drop(&mut self) {
        unsafe {
            let p = (self.0).0;
            if p.is_null() {
                return;
            }
            let state = &*p.add(6).cast::<AtomicUsize>();
            let old = state.fetch_or(4, AcqRel);
            if old & 10 == 8 {
                let table = *p.add(2) as *const Method;
                (*table.add(2))(*p.add(3));
            }
            if old & 3 == 1 {
                state.fetch_and(!1, AcqRel);
                let table = *p.add(4) as *const Method;
                (*table.add(3))(*p.add(5));
            }
            if old & 2 != 0 {
                *p.add(7).cast::<u8>() = 0
            }
        }
    }
}
#[repr(transparent)]
pub struct Handle(pub Ptr);
impl Drop for Handle {
    fn drop(&mut self) {
        unsafe {
            if !self.0.is_null() && (*self.0.cast::<AtomicUsize>()).fetch_sub(1, Release) == 1 {
                std::sync::atomic::fence(Acquire);
                finish(&self.0);
            }
        }
    }
}
#[no_mangle]
pub unsafe fn close_receiver(slot: *mut Receiver) {
    std::ptr::drop_in_place(slot)
}

#[cfg(test)]
use std::sync::atomic::AtomicU32;
#[cfg(test)]
static EVENTS: AtomicU32 = AtomicU32::new(0);
#[cfg(test)]
unsafe fn finish(_: *const Ptr) {
    EVENTS.fetch_or(4, Relaxed);
}

#[test]
fn transitions() {
    unsafe extern "C-unwind" fn wrong(_: usize) {
        panic!("wrong method")
    }
    unsafe extern "C-unwind" fn wake(data: usize) {
        EVENTS.fetch_or(1, Relaxed);
        if data == 1 {
            panic!("wake")
        }
    }
    unsafe extern "C-unwind" fn discard(data: usize) {
        EVENTS.fetch_or(2, Relaxed);
        if data == 2 {
            panic!("discard")
        }
    }
    let first: [Method; 4] = [wrong, wrong, wake, wrong];
    let second: [Method; 4] = [wrong, wrong, wrong, discard];
    drop(Receiver(Handle(std::ptr::null_mut())));
    for flags in 0..16 {
        for count in 1..=2 {
            for fail in 0..=2 {
                EVENTS.store(0, Relaxed);
                let mut words = [
                    count,
                    1,
                    first.as_ptr() as usize,
                    fail,
                    second.as_ptr() as usize,
                    fail,
                    flags | 256,
                    usize::MAX,
                ];
                let r = Receiver(Handle(words.as_mut_ptr()));
                let failed = std::panic::catch_unwind(move || drop(r)).is_err();
                let woke = matches!(flags, 8 | 9 | 12 | 13);
                let cleared = matches!(flags, 1 | 5 | 9 | 13) && !(woke && fail == 1);
                assert_eq!(failed, woke && fail == 1 || cleared && fail == 2);
                assert_eq!(words[0], count - 1);
                assert_eq!(words[6], (flags | 260) - cleared as usize);
                assert_eq!(words[7], if flags & 2 == 0 { usize::MAX } else { !255 });
                assert_eq!(
                    EVENTS.load(Relaxed),
                    woke as u32 + 2 * cleared as u32 + 4 * (count == 1) as u32
                );
            }
        }
    }
}
