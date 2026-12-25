use std::sync::atomic::{AtomicUsize, Ordering::*};
type Ptr = *mut usize;
#[cfg(not(test))]
extern "C" {
    fn release(p: Ptr, size: usize, flags: u32);
}
#[cfg(not(test))]
extern "C-unwind" {
    fn finish(slot: Ptr);
    fn process_boundary(slot: Ptr);
}
#[inline(never)]
unsafe fn process(slot: Ptr) {
    process_boundary(slot)
}

unsafe fn last(p: Ptr) -> bool {
    if (*p.cast::<AtomicUsize>()).fetch_sub(1, Release) != 1 {
        return false;
    }
    std::sync::atomic::fence(Acquire);
    true
}
struct Weak(Ptr);
impl Drop for Weak {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            if self.0 as usize != usize::MAX && last(self.0.add(1)) {
                release(self.0, 48, 0)
            }
        }
    }
}
#[repr(transparent)]
struct Scope(Ptr);
impl Drop for Scope {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            let p = self.0;
            if !p.is_null() && last(p) {
                finish(&mut self.0 as *mut Ptr as Ptr)
            }
        }
    }
}
struct Storage(Ptr, Ptr);
impl Drop for Storage {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            let n = *self.1.add(1);
            if n != 0 {
                let align = *self.1.add(2);
                let flags = if align > 16 || align > n {
                    std::num::NonZeroUsize::new_unchecked(align).trailing_zeros()
                } else {
                    0
                };
                release(self.0, n, flags)
            }
        }
    }
}
#[repr(transparent)]
struct Outcome([usize; 3]);
impl Drop for Outcome {
    #[inline(always)]
    fn drop(&mut self) {
        if self.0[0] != 0 && self.0[1] != 0 {
            unsafe {
                let data = self.0[1] as Ptr;
                let table = self.0[2] as Ptr;
                let _storage = Storage(data, table);
                if *table != 0 {
                    let call: unsafe extern "C-unwind" fn(Ptr) = std::mem::transmute(*table);
                    call(data)
                }
            }
        }
    }
}
#[repr(C)]
struct Payload(Scope, Outcome);
impl Drop for Payload {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe { process((self as *mut Self).cast()) }
    }
}
/// Requires final ownership of a valid packet and live indicated tables.
#[no_mangle]
pub unsafe fn dispose(slot: *const Ptr) {
    let p = *slot;
    let _weak = Weak(p);
    p.add(2).cast::<Payload>().drop_in_place()
}

#[cfg(test)]
use cases::{finish, process_boundary, release};
#[cfg(test)]
mod cases {
    use super::*;
    use std::sync::Mutex;
    static EVENTS: Mutex<Vec<(usize, u32)>> = Mutex::new(Vec::new());
    static MODE: AtomicUsize = AtomicUsize::new(0);
    pub unsafe fn process_boundary(slot: Ptr) {
        EVENTS.lock().unwrap().push((1, 0));
        match MODE.load(Relaxed) {
            0 => *slot.add(1) = 0,
            1 => panic!("processing"),
            _ => (), // synthetic preserved payload
        }
    }
    pub fn finish(_: Ptr) {
        EVENTS.lock().unwrap().push((2, 0));
        if MODE.load(Relaxed) == 2 {
            panic!("scope")
        }
    }
    unsafe extern "C-unwind" fn drop_data(_: Ptr) {
        EVENTS.lock().unwrap().push((3, 0));
        if MODE.load(Relaxed) == 3 {
            panic!("payload")
        }
    }
    pub fn release(_: Ptr, size: usize, flags: u32) {
        EVENTS.lock().unwrap().push((size, flags));
    }
    #[test]
    fn ownership() {
        for mode in 0..5 {
            MODE.store(mode, Relaxed);
            for count in 0usize..3 {
                for weak in 1..=2 {
                    for (tag, present, callback, n, align, expected) in [
                        (0, true, true, 16, 8, 0),
                        (1, false, true, 16, 8, 0),
                        (1, true, false, 16, 8, 0),
                        (1, true, true, 0, 1, 0),
                        (1, true, true, 16, 16, 0),
                        (1, true, true, 32, 32, 5),
                        (1, true, true, 8, 16, 4),
                    ] {
                        let mut scope = count;
                        let mut data = [0usize; 4];
                        let table = [
                            if callback {
                                drop_data as *const () as usize
                            } else {
                                0
                            },
                            n,
                            align,
                        ];
                        let mut packet = [
                            0,
                            weak,
                            if count == 0 {
                                0
                            } else {
                                &mut scope as Ptr as usize
                            },
                            tag,
                            if present {
                                data.as_mut_ptr() as usize
                            } else {
                                0
                            },
                            table.as_ptr() as usize,
                        ];
                        let slot = packet.as_mut_ptr();
                        let error = std::panic::catch_unwind(|| unsafe { dispose(&slot) });
                        let remaining = mode != 0 && tag != 0 && present;
                        let mut want = vec![(1, 0)];
                        if count == 1 {
                            want.push((2, 0))
                        }
                        if remaining && callback {
                            want.push((3, 0))
                        }
                        if remaining && n != 0 {
                            want.push((n, expected))
                        }
                        if weak == 1 {
                            want.push((48, 0))
                        }
                        assert_eq!(std::mem::take(&mut *EVENTS.lock().unwrap()), want);
                        assert_eq!(
                            error.is_err(),
                            mode == 1
                                || mode == 2 && count == 1
                                || mode == 3 && remaining && callback
                        );
                        assert_eq!((scope, packet[1]), (count.saturating_sub(1), weak - 1));
                    }
                }
            }
        }
    }
}
