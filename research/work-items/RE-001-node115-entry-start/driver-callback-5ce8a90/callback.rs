use std::sync::atomic::{AtomicUsize, Ordering::*};
type Ptr = *mut usize;
type Callback = unsafe extern "C-unwind" fn(usize);
#[cfg(not(test))]
extern "C" {
    fn release(p: Ptr, bytes: usize, flags: u32);
}
#[cfg(not(test))]
extern "C-unwind" {
    fn finish(slot: *const Ptr);
}
unsafe fn last(p: Ptr) -> bool {
    if (*p.cast::<AtomicUsize>()).fetch_sub(1, Release) != 1 {
        return false;
    }
    std::sync::atomic::fence(Acquire);
    true
}
struct Weak<const N: usize>(Ptr);
impl<const N: usize> Drop for Weak<N> {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            if self.0 as usize != usize::MAX && last(self.0.add(1)) {
                release(self.0, N, 0);
            }
        }
    }
}
struct Strong(Ptr, Ptr);
impl Drop for Strong {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            if last(self.1) {
                finish(self.0.cast());
            }
        }
    }
}
unsafe fn invoke(p: Ptr, index: usize, method: usize) {
    let table = *p.add(index) as *const Callback;
    (*table.add(method))(*p.add(index + 1));
}
/// Requires the final strong slot of a live 24-byte owner with valid callback tables.
#[no_mangle]
pub unsafe fn notify(slot: *const Ptr) {
    let base = *slot;
    let _weak = Weak::<24>(base);
    let ptr = base.add(2);
    let p = *ptr as Ptr;
    if !p.is_null() {
        let _strong = Strong(ptr, p);
        let state = &*p.add(6).cast::<AtomicUsize>();
        let mut old = state.load(Acquire);
        while old & 4 == 0 {
            match state.compare_exchange_weak(old, old | 2, AcqRel, Acquire) {
                Ok(_) => {
                    if old & 1 != 0 {
                        invoke(p, 4, 2);
                    }
                    break;
                }
                Err(new) => old = new,
            }
        }
    }
}
/// Requires the final strong slot of a 64-byte allocation with live indicated callbacks.
#[no_mangle]
pub unsafe fn dispose(slot: *const Ptr) {
    let p = *slot;
    let _weak = Weak::<64>(p);
    let bits = *p.add(6);
    if bits & 1 != 0 {
        invoke(p, 4, 3)
    }
    if bits & 8 != 0 {
        invoke(p, 2, 3)
    }
}

#[cfg(test)]
use cases::{finish, release};
#[cfg(test)]
mod cases {
    use super::*;
    use std::sync::Mutex;
    static TRACE: Mutex<Vec<usize>> = Mutex::new(Vec::new());
    static FAIL: AtomicUsize = AtomicUsize::new(0);
    fn event(x: usize) {
        TRACE.lock().unwrap().push(x);
        if FAIL.load(Relaxed) == x {
            panic!("callback {x}")
        }
    }
    unsafe extern "C-unwind" fn wake(x: usize) {
        event(x + 1)
    }
    unsafe extern "C-unwind" fn drop_handle(x: usize) {
        event(x)
    }
    pub unsafe fn finish(slot: *const Ptr) {
        dispose(slot)
    }
    pub fn release(_: Ptr, n: usize, flags: u32) {
        assert_eq!(flags, 0);
        event(n)
    }
    #[test]
    fn nested() {
        let table: [Callback; 4] = [wake, wake, wake, drop_handle];
        let t = table.as_ptr() as usize;
        for state in 0..16 {
            for fail in [0, 41, 40, 20] {
                for (strong, weak) in [(0, 1), (1, 1), (1, 2), (2, 1)] {
                    let mut inner = [strong, weak, t, 20, t, 40, state, 0];
                    let mut outer = [
                        0,
                        weak,
                        if strong == 0 {
                            0
                        } else {
                            inner.as_mut_ptr() as usize
                        },
                    ];
                    FAIL.store(fail, Relaxed);
                    let ptr = outer.as_mut_ptr();
                    let err = std::panic::catch_unwind(|| unsafe { notify(&ptr) }).is_err();
                    let mut expected = Vec::new();
                    if strong != 0 && state & 5 == 1 {
                        expected.push(41);
                    }
                    if strong == 1 {
                        if state & 1 != 0 {
                            expected.push(40);
                        }
                        if state & 8 != 0 && !(state & 1 != 0 && fail == 40) {
                            expected.push(20);
                        }
                        if weak == 1 {
                            expected.push(64);
                        }
                    }
                    if weak == 1 {
                        expected.push(24);
                    }
                    assert_eq!(err, expected.contains(&fail));
                    assert_eq!(std::mem::take(&mut *TRACE.lock().unwrap()), expected);
                    assert_eq!(outer[1], weak - 1);
                    assert_eq!(inner[0], strong.saturating_sub(1));
                    assert_eq!(inner[1], weak - usize::from(strong == 1));
                    assert_eq!(
                        inner[6],
                        if strong != 0 && state & 4 == 0 {
                            state | 2
                        } else {
                            state
                        }
                    );
                }
            }
        }
    }
}
