use std::sync::atomic::{fence, AtomicUsize, Ordering::*};
type P = *mut usize;
#[cfg(not(test))]
extern "C" {
    fn release(p: P, size: usize, flags: u32);
    fn free(p: P);
}
#[cfg(not(test))]
extern "C-unwind" {
    fn finish_thread(slot: *const P);
}
unsafe fn last(p: P) -> bool {
    if (*p.cast::<AtomicUsize>()).fetch_sub(1, Release) == 1 {
        fence(Acquire);
        true
    } else {
        false
    }
}
struct ScopeWeak(P);
impl Drop for ScopeWeak {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            if self.0 as usize != usize::MAX && last(self.0.add(1)) {
                release(self.0, 40, 0);
            }
        }
    }
}
#[no_mangle]
pub unsafe fn scope_end(slot: *const P) {
    let scope = *slot;
    let _guard = ScopeWeak(scope);
    let handle = scope.add(2).cast::<P>();
    if last(*handle) {
        finish_thread(handle)
    }
}
#[no_mangle]
pub unsafe fn thread_end(slot: *const P) {
    let thread = *slot;
    let name = *thread.add(3).cast::<P>();
    if !name.is_null() {
        let size = *thread.add(4);
        name.cast::<u8>().write(0);
        if size != 0 {
            release(name, size, 0)
        }
    }
    if thread as usize != usize::MAX && last(thread.add(1)) {
        free(thread)
    }
}

#[cfg(test)]
use test::{finish_thread, free, release};
#[cfg(test)]
mod test {
    use super::*;
    use std::sync::Mutex;
    static EVENTS: Mutex<Vec<(usize, usize)>> = Mutex::new(Vec::new());
    pub unsafe fn release(p: P, size: usize, flags: u32) {
        assert_eq!(flags, 0);
        EVENTS.lock().unwrap().push((p as usize, size))
    }
    pub unsafe fn free(p: P) {
        EVENTS.lock().unwrap().push((p as usize, 0))
    }
    pub unsafe fn finish_thread(slot: *const P) {
        thread_end(slot)
    }
    #[test]
    fn paths() {
        for strong in [1, 2, usize::MAX] {
            for weak in [1, 2, usize::MAX] {
                for outer in [1, 2, usize::MAX] {
                    for size in [None, Some(0), Some(1), Some(8)] {
                        let mut buf = usize::MAX;
                        let ptr = if size.is_some() {
                            &mut buf as P as usize
                        } else {
                            0
                        };
                        let mut t = [strong, weak, 0, ptr, size.unwrap_or(7), 99];
                        let addr = t.as_mut_ptr() as usize;
                        let mut s = [0, outer, addr, 33, 44];
                        let a = s.as_mut_ptr();
                        unsafe { scope_end(&a) };
                        assert_eq!(s, [0, outer - 1, addr, 33, 44]);
                        assert_eq!(
                            t,
                            [
                                strong - 1,
                                weak - usize::from(strong == 1),
                                0,
                                ptr,
                                size.unwrap_or(7),
                                99
                            ]
                        );
                        let mut expected = vec![];
                        if strong == 1 {
                            if let Some(n) = size {
                                if n > 0 {
                                    expected.push((ptr, n))
                                }
                            }
                            if weak == 1 {
                                expected.push((addr, 0))
                            }
                        }
                        if outer == 1 {
                            expected.push((a as usize, 40))
                        }
                        assert_eq!(
                            buf,
                            if strong == 1 && ptr != 0 {
                                usize::MAX - 255
                            } else {
                                usize::MAX
                            }
                        );
                        assert_eq!(std::mem::take(&mut *EVENTS.lock().unwrap()), expected);
                    }
                }
            }
        }
    }
}
