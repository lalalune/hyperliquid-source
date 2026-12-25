use std::sync::atomic::{AtomicUsize, Ordering::*};
type Ptr = *mut u8;
#[cfg(not(test))]
extern "C" {
    fn release(p: Ptr, size: usize, flags: u32);
    fn pthread_detach(id: usize) -> i32;
}
#[cfg(not(test))]
extern "C-unwind" {
    fn first(p: Ptr);
    fn second(p: Ptr);
    fn last(p: Ptr);
    fn other(p: Ptr);
    fn clear_rows(p: Ptr);
    fn clear_io(p: Ptr);
}
#[inline(never)]
unsafe fn rows(p: Ptr) {
    clear_rows(p)
}
#[inline(never)]
unsafe fn io(p: Ptr) {
    clear_io(p)
}

unsafe fn final_ref(p: Ptr) -> bool {
    if (*p.cast::<AtomicUsize>()).fetch_sub(1, Release) != 1 {
        return false;
    }
    std::sync::atomic::fence(Acquire);
    true
}
struct Field<const OFFSET: usize>(Ptr);
impl<const OFFSET: usize> Drop for Field<OFFSET> {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            let base = self.0;
            let p = base.wrapping_add(OFFSET);
            match OFFSET {
                8 => {
                    if base as usize != usize::MAX && final_ref(p) {
                        release(base, 272, 0)
                    }
                }
                72 => {
                    let n = *p.cast::<usize>();
                    if n != 0 {
                        release(*p.add(8).cast::<Ptr>(), n.wrapping_mul(16), 0)
                    }
                }
                104 => io(p),
                160 => thread(p),
                _ => {
                    let counter = *p.cast::<Ptr>();
                    if (OFFSET == 48 || OFFSET == 168 || !counter.is_null()) && final_ref(counter) {
                        match OFFSET {
                            152 => other(p),
                            168 => second(p),
                            _ => last(p),
                        }
                    }
                }
            }
        }
    }
}
#[inline(never)]
unsafe fn thread(p: Ptr) {
    detach(p)
}
#[inline(always)]
unsafe fn detach(p: Ptr) {
    let counter = *p.cast::<Ptr>();
    if !counter.is_null() {
        pthread_detach(*p.add(16).cast::<usize>());
        let _packet = Field::<168>(p.wrapping_sub(160));
        if final_ref(counter) {
            first(p)
        }
    }
}
/// # Safety
/// The slot owns a final strong reference with all observed fields initialized.
#[no_mangle]
pub unsafe fn driver(slot: *const Ptr) {
    let p = *slot;
    let _weak = Field::<8>(p);
    let _end = Field::<224>(p);
    let _prev = Field::<208>(p);
    let _required = Field::<48>(p);
    group(p);
}
#[inline(always)]
unsafe fn group(p: Ptr) {
    let _io = Field::<104>(p);
    let guard = Field::<160>(p);
    let _optional = Field::<152>(p);
    let _buffer = Field::<72>(p);
    rows(p.add(72));
    drop(_buffer);
    drop(_optional);
    std::mem::forget(guard);
    detach(p.add(160));
}

#[cfg(test)]
use tests::*;
#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    static BASE: AtomicUsize = AtomicUsize::new(0);
    static FAIL: AtomicUsize = AtomicUsize::new(0);
    static LOG: Mutex<Vec<usize>> = Mutex::new(Vec::new());

    fn event(id: usize) {
        LOG.lock().unwrap().push(id);
        if FAIL.load(Relaxed) == id {
            panic!("unwind at {id}")
        }
    }
    fn offset(p: Ptr) -> usize {
        p as usize - BASE.load(Relaxed)
    }
    pub fn clear_rows(p: Ptr) {
        event(offset(p))
    }
    pub fn clear_io(p: Ptr) {
        event(offset(p))
    }
    pub fn other(p: Ptr) {
        event(offset(p))
    }
    pub fn first(p: Ptr) {
        event(offset(p))
    }
    pub fn second(p: Ptr) {
        event(offset(p))
    }
    pub fn last(p: Ptr) {
        event(offset(p))
    }
    pub fn pthread_detach(id: usize) -> i32 {
        event(id);
        -1
    }
    pub fn release(p: Ptr, n: usize, flags: u32) {
        assert_eq!(flags, 0);
        assert!(matches!((offset(p), n), (0, 272) | (96, 32)));
        event(n)
    }
    #[test]
    fn order() {
        for fail in [0, 72, 152, 160, 168, 104, 48, 208, 224] {
            for mode in 0..3 {
                let mut words = [0usize; 34];
                let p = words.as_mut_ptr().cast::<u8>();
                BASE.store(p as usize, Relaxed);
                FAIL.store(fail, Relaxed);
                let count = if mode == 2 { 2 } else { 1 };
                let mut counts = [count; 6];
                words[1] = count;
                words[9] = if mode == 1 { 0 } else { 2 };
                words[10] = p.wrapping_add(96) as usize;
                words[22] = 176;
                for (n, off) in counts.iter_mut().zip([152, 160, 168, 48, 208, 224]) {
                    if mode != 1 || off == 48 {
                        words[off / 8] = std::ptr::from_mut(n) as usize;
                    }
                }
                let err = std::panic::catch_unwind(|| unsafe { driver(&p) }).is_err();
                let expected: &[usize] = match mode {
                    0 => &[72, 32, 152, 176, 160, 168, 104, 48, 208, 224, 272],
                    1 => &[72, 104, 48, 272],
                    _ => &[72, 32, 176, 104],
                };
                assert_eq!(err, expected.contains(&fail));
                assert_eq!(std::mem::take(&mut *LOG.lock().unwrap()), expected);
                assert_eq!(words[1], count - 1);
                assert_eq!(
                    counts,
                    if mode == 1 {
                        [1, 1, 1, 0, 1, 1]
                    } else {
                        [count - 1; 6]
                    }
                );
            }
        }
    }
}
