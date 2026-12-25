use std::fmt;
use std::io::{Error, Write};
#[repr(C)]
pub struct Adapter(usize, Option<Error>);
#[no_mangle]
pub static RETRY: unsafe fn(*mut Error) = retry;
#[inline(never)]
unsafe fn retry(e: *mut Error) {
    std::ptr::drop_in_place(e)
}
struct Zero;
impl Write for Zero {
    fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
        Ok(0)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
#[inline(always)]
fn send(a: &mut Adapter, mut s: &[u8]) -> fmt::Result {
    #[cfg(test)]
    use fixture::{__errno_location, write};
    #[cfg(not(test))]
    extern "C" {
        fn write(fd: i32, s: *const u8, n: usize) -> isize;
        fn __errno_location() -> *const i32;
    }
    let e = loop {
        if s.is_empty() {
            return Ok(());
        }
        let n = unsafe { write(2, s.as_ptr(), s.len()) };
        // Keep the Result addressable. Consume its only owning variant once,
        // either in place for retry or by transfer to the adapter.
        let mut result = std::mem::ManuallyDrop::new(if n == -1 {
            Err(Error::from_raw_os_error(unsafe { *__errno_location() }))
        } else {
            Ok(n as usize)
        });
        match &mut *result {
            Ok(0) => break Zero.write_all(b"x").unwrap_err(),
            Ok(k) => s = &s[*k..],
            Err(e) if e.raw_os_error() == Some(4) => unsafe { retry(e) },
            Err(e) => break unsafe { std::ptr::read(e) },
        }
    };
    a.1 = Some(e);
    Err(fmt::Error)
}
#[no_mangle]
pub fn string(a: &mut Adapter, s: &str) -> fmt::Result {
    send(a, s.as_bytes())
}
#[no_mangle]
pub fn character(a: &mut Adapter, c: char) -> fmt::Result {
    send(a, c.encode_utf8(&mut [0; 4]).as_bytes())
}
#[cfg(test)]
mod fixture {
    use super::*;
    use std::sync::{
        atomic::{AtomicI32, Ordering},
        Mutex,
    };
    static INPUT: Mutex<(Vec<u8>, Vec<isize>)> = Mutex::new((vec![], vec![]));
    static CODE: AtomicI32 = AtomicI32::new(0);
    pub fn __errno_location() -> *const i32 {
        CODE.as_ptr()
    }
    pub unsafe fn write(fd: i32, p: *const u8, n: usize) -> isize {
        let mut i = INPUT.lock().unwrap();
        assert_eq!(fd, 2);
        assert_eq!(std::slice::from_raw_parts(p, n), i.0);
        let k = i.1.remove(0);
        if k < 0 {
            CODE.store(-k as i32, Ordering::Relaxed);
            return -1;
        }
        i.0.drain(..k as usize);
        k
    }
    #[test]
    fn paths() {
        let mut count = 0;
        for c in [
            '\0',
            '\u{7f}',
            '\u{80}',
            '\u{7ff}',
            '\u{800}',
            '\u{d7ff}',
            '\u{e000}',
            '\u{ffff}',
            '\u{10000}',
            '\u{10ffff}',
        ] {
            let text = c.to_string();
            for use_char in [false, true] {
                for split in 0..text.len() {
                    for end in [0, -5, (text.len() - split) as isize] {
                        let mut steps = vec![-4];
                        if split > 0 {
                            steps.extend([split as isize, -4])
                        }
                        steps.push(end);
                        *INPUT.lock().unwrap() = (text.as_bytes().to_vec(), steps);
                        let mut a = Adapter(9, Some(Error::from_raw_os_error(11)));
                        let res = if use_char {
                            character(&mut a, c)
                        } else {
                            string(&mut a, &text)
                        };
                        assert_eq!(res.is_ok(), end > 0);
                        assert_eq!(a.0, 9);
                        let old = a.1.unwrap();
                        if end == 0 {
                            assert_eq!(old.kind(), std::io::ErrorKind::WriteZero)
                        } else {
                            assert_eq!(old.raw_os_error(), Some(if end > 0 { 11 } else { 5 }))
                        }
                        let input = INPUT.lock().unwrap();
                        assert!(input.1.is_empty());
                        assert_eq!(input.0.len(), if end > 0 { 0 } else { text.len() - split });
                        count += 1;
                    }
                }
            }
        }
        assert_eq!(count, 156);
        string(&mut Adapter(0, None), "").unwrap();
    }
}
