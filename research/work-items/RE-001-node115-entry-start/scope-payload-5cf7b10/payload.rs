type Ptr = *mut usize;
static MARKER: u8 = 0;
#[cfg(not(test))]
extern "C" {
    fn release(data: Ptr, size: usize, flags: u32);
    fn delete(data: Ptr);
    fn foreign() -> !;
}
#[repr(C)]
pub struct Pair(Ptr, Ptr);

#[no_mangle]
pub unsafe extern "C-unwind" fn take(exception: Ptr) -> Pair {
    if *exception != usize::from_le_bytes(*b"MOZ\0RUST") {
        delete(exception);
        foreign()
    }
    if *exception.add(4) != &MARKER as *const u8 as usize {
        foreign()
    }
    let payload = exception.add(5).cast::<Pair>().read();
    release(exception, 56, 0);
    payload
}

struct Buffer(Ptr, Ptr);
impl Drop for Buffer {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            let size = *self.1.add(1);
            if size != 0 {
                let alignment = std::num::NonZeroUsize::new_unchecked(*self.1.add(2));
                let flags = if alignment.get() > 16 || alignment.get() > size {
                    alignment.trailing_zeros()
                } else {
                    0
                };
                release(self.0, size, flags)
            }
        }
    }
}

#[no_mangle]
pub unsafe extern "C-unwind" fn dispose(data: Ptr, table: Ptr) {
    if !data.is_null() {
        let _buffer = Buffer(data, table);
        if *table != 0 {
            let destructor: unsafe extern "C-unwind" fn(Ptr) = std::mem::transmute(*table);
            destructor(data)
        }
    }
}

#[cfg(test)]
use checks::*;
#[cfg(test)]
mod checks {
    use super::*;
    use std::sync::Mutex;
    static EVENTS: Mutex<Vec<(usize, usize, u32)>> = Mutex::new(Vec::new());
    pub unsafe fn release(p: Ptr, n: usize, f: u32) {
        EVENTS.lock().unwrap().push((p as usize, n, f))
    }
    pub unsafe fn delete(p: Ptr) {
        release(p, 0, 1)
    }
    pub unsafe fn foreign() -> ! {
        panic!("foreign")
    }
    unsafe extern "C-unwind" fn destroy(p: Ptr) {
        release(p, 0, 2);
        if *p == 2 {
            panic!("test unwind")
        }
    }
    fn drain() -> Vec<(usize, usize, u32)> {
        std::mem::take(&mut *EVENTS.lock().unwrap())
    }
    #[test]
    fn transfer() {
        let mut header = [0usize; 7];
        let e = header.as_mut_ptr();
        for class in [0, usize::from_le_bytes(*b"MOZ\0RUST")] {
            for marker in [0, &MARKER as *const u8 as usize] {
                header[0] = class;
                header[4] = marker;
                let result = std::panic::catch_unwind(|| unsafe { take(e) });
                assert_eq!(result.is_ok(), class != 0 && marker != 0);
                let expected = if class == 0 {
                    vec![(e as usize, 0, 1)]
                } else if marker == 0 {
                    vec![]
                } else {
                    vec![(e as usize, 56, 0)]
                };
                assert_eq!(drain(), expected);
            }
        }
        unsafe { dispose(std::ptr::null_mut(), std::ptr::null_mut()) };
        assert!(drain().is_empty());
        for size in [0, 8, 16, 32, usize::MAX] {
            for (align, exponent) in [(1, 0), (8, 3), (16, 4), (32, 5), (64, 6)] {
                for mode in 0..3 {
                    let mut value: usize = mode;
                    let data = &mut value as Ptr as usize;
                    let mut table = [
                        if mode == 0 {
                            0
                        } else {
                            destroy as *const () as usize
                        },
                        size,
                        align,
                    ];
                    header[5] = data;
                    header[6] = table.as_mut_ptr() as usize;
                    let Pair(p, t) = unsafe { take(e) };
                    assert_eq!((p as usize, t as usize), (data, header[6]));
                    let raised = std::panic::catch_unwind(|| unsafe { dispose(p, t) }).is_err();
                    assert_eq!(raised, mode == 2);
                    let mut expected = vec![(e as usize, 56, 0)];
                    if mode != 0 {
                        expected.push((data, 0, 2))
                    }
                    if size != 0 {
                        expected.push((
                            data,
                            size,
                            if align <= size.min(16) { 0 } else { exponent },
                        ))
                    }
                    assert_eq!(drain(), expected);
                }
            }
        }
    }
}
