use std::sync::atomic::{AtomicU32, AtomicU8, AtomicUsize, Ordering::*};
type Ptr = *mut usize;
#[cfg(not(test))]
extern "C" {
    fn release(p: Ptr, size: usize, flags: u32);
    fn syscall(n: i64, ...) -> i64;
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
struct Clear(Ptr);
impl Drop for Clear {
    fn drop(&mut self) {
        unsafe {
            *self.0 = 0;
        }
    }
}
#[no_mangle]
pub unsafe extern "C-unwind" fn notify(packet: Ptr) {
    let failed = (*packet.add(1) & 1 != 0) & (*packet.add(2) != 0);
    let result = std::panic::catch_unwind(|| {
        let _clear = Clear(packet.add(1));
        packet.add(1).cast::<Outcome>().drop_in_place();
    });
    if let Err(_error) = result {
        fatal(&mut std::mem::MaybeUninit::uninit());
        std::process::abort()
    }
    let scope = *packet.cast::<Ptr>();
    if !scope.is_null() {
        if failed {
            (*scope.add(4).cast::<AtomicU8>()).store(1, Relaxed);
        }
        if (*scope.add(3).cast::<AtomicUsize>()).fetch_sub(1, Release) == 1 {
            let word = (*scope.add(2).cast::<Ptr>()).add(5).cast::<AtomicU32>();
            if (*word).swap(1, Release) == u32::MAX {
                syscall(202, word, 129i32, 1i32);
            }
        }
    }
}
#[cfg(not(test))]
#[inline(never)]
unsafe fn fatal(dst: &mut std::mem::MaybeUninit<u8>) {
    extern "Rust" {
        fn report(dst: &mut std::mem::MaybeUninit<u8>, message: &str);
    }
    report(
        dst,
        "fatal runtime error: thread result panicked on drop, aborting\n",
    )
}

#[cfg(test)]
use tests::{fatal, release, syscall};
#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    static EVENTS: Mutex<Vec<(usize, usize)>> = Mutex::new(vec![]);
    pub unsafe fn release(p: Ptr, n: usize, flags: u32) {
        assert_eq!((n, flags), (8, 0));
        EVENTS.lock().unwrap().push((1, p as usize));
    }
    pub unsafe fn syscall(n: i64, word: *mut AtomicU32, op: i32, count: i32) {
        assert_eq!((n, op, count), (202, 129, 1));
        assert_eq!((*word).load(Relaxed), 1);
        EVENTS.lock().unwrap().push((2, word as usize));
    }
    pub unsafe fn fatal(_: &mut std::mem::MaybeUninit<u8>) {
        panic!("caught")
    }
    unsafe extern "C-unwind" fn destroy(p: Ptr) {
        EVENTS.lock().unwrap().push((0, p as usize));
        if *p == 1 {
            panic!("drop")
        }
    }
    #[test]
    fn paths() {
        let mut table = [destroy as *const () as usize, 8, 8];
        for tag in [0, 1, 2, 3, usize::MAX] {
            for mode in [None, Some(0), Some(1)] {
                for count in [0, 1, 2, usize::MAX] {
                    for prior in [0, 1, 2, u32::MAX] {
                        for flag in [0, 1] {
                            let mut thread = [0usize; 6];
                            thread[5] = (0xaabbccddusize << 32) | prior as usize;
                            let mut scope = [7, 9, thread.as_mut_ptr() as usize, count, flag];
                            let mut payload: usize = mode.unwrap_or(0);
                            let data = if mode.is_some() {
                                &mut payload as Ptr as usize
                            } else {
                                0
                            };
                            let mut packet = [
                                if count > 0 {
                                    scope.as_mut_ptr() as usize
                                } else {
                                    0
                                },
                                tag,
                                data,
                                table.as_mut_ptr() as usize,
                            ];
                            let caught =
                                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| unsafe {
                                    notify(packet.as_mut_ptr())
                                }))
                                .is_err();
                            let dropped = tag != 0 && data != 0;
                            let fatal = dropped && mode == Some(1);
                            assert_eq!(caught, fatal);
                            let active = count > 0 && !fatal;
                            let last = active && count == 1;
                            assert_eq!(packet[1], 0);
                            assert_eq!(scope[3], count - usize::from(active));
                            assert_eq!(
                                scope[4],
                                flag | usize::from(active && dropped && tag % 2 == 1)
                            );
                            assert_eq!(
                                thread[5],
                                (0xaabbccddusize << 32) | if last { 1 } else { prior as usize }
                            );
                            let mut expected = vec![];
                            if dropped {
                                expected.extend([(0, data), (1, data)]);
                            }
                            if last && prior == u32::MAX {
                                expected.push((2, thread.as_mut_ptr().wrapping_add(5) as usize));
                            }
                            assert_eq!(std::mem::take(&mut *EVENTS.lock().unwrap()), expected);
                        }
                    }
                }
            }
        }
    }
}
