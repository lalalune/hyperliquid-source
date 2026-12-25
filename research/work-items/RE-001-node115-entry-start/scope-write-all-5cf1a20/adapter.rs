use std::io::{self, Write};
pub struct Sink;
impl Write for Sink {
    #[inline]
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        #[cfg(test)]
        use tests::{__errno_location, write};
        #[cfg(not(test))]
        extern "C" {
            fn write(fd: i32, data: *const u8, n: usize) -> isize;
            fn __errno_location() -> *const i32;
        }
        let n = unsafe { write(2, data.as_ptr(), data.len()) };
        if n == -1 {
            Err(io::Error::from_raw_os_error(unsafe { *__errno_location() }))
        } else {
            Ok(n as usize)
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
#[repr(C)]
pub struct Adapter(usize, Option<Old>);
#[inline(always)]
fn send(a: &mut Adapter, s: &[u8]) -> std::fmt::Result {
    Sink.write_all(s).map_err(|e| {
        a.1 = Some(Old(std::mem::ManuallyDrop::new(e)));
        std::fmt::Error
    })
}
#[no_mangle]
pub fn string(a: &mut Adapter, s: &str) -> std::fmt::Result {
    send(a, s.as_bytes())
}
#[no_mangle]
pub fn character(a: &mut Adapter, c: char) -> std::fmt::Result {
    send(a, c.encode_utf8(&mut [0; 4]).as_bytes())
}
#[repr(transparent)]
// A private owner moves its error once into the value-taking boundary.
struct Old(std::mem::ManuallyDrop<io::Error>);
impl Drop for Old {
    #[inline(always)]
    fn drop(&mut self) {
        dispose(unsafe { std::mem::ManuallyDrop::take(&mut self.0) })
    }
}
#[inline(never)]
fn dispose(e: io::Error) {
    drop(e)
}
// Reuse the independent allocation model and address-taken error drop.
#[cfg(not(test))]
#[allow(dead_code)]
#[path = "../scope-error-5cee460/error.rs"]
mod prior;
#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        atomic::{AtomicUsize, Ordering::SeqCst},
        Mutex,
    };
    static SINK: Mutex<(Vec<u8>, Vec<isize>)> = Mutex::new((vec![], vec![]));
    static DROPS: AtomicUsize = AtomicUsize::new(0);
    static CODE: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);
    pub fn __errno_location() -> *const i32 {
        CODE.as_ptr()
    }
    pub unsafe fn write(fd: i32, p: *const u8, n: usize) -> isize {
        let mut sink = SINK.lock().unwrap();
        assert_eq!(fd, 2);
        assert_eq!(std::slice::from_raw_parts(p, n), sink.0);
        let k = sink.1.remove(0);
        if k < 0 {
            CODE.store(-k as i32, SeqCst);
            return -1;
        }
        sink.0.drain(..n.min(k as usize));
        k
    }
    #[derive(Debug)]
    struct Payload(bool);
    impl std::fmt::Display for Payload {
        fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("synthetic")
        }
    }
    impl std::error::Error for Payload {}
    impl Drop for Payload {
        fn drop(&mut self) {
            DROPS.fetch_add(1, SeqCst);
            assert!(!self.0, "synthetic unwind")
        }
    }
    #[test]
    fn replacement() {
        for ch in ['\u{7f}', '\u{80}', '\u{800}', '\u{10000}'] {
            for scalar in [false, true] {
                let s = ch.to_string();
                for end in [-5, 0, 1, 2] {
                    for panic in [false, true] {
                        let mut steps = vec![-4];
                        if s.len() > 1 {
                            steps.extend([(s.len() - 1) as isize, -4])
                        }
                        steps.push(end);
                        *SINK.lock().unwrap() = (s.as_bytes().to_vec(), steps);
                        let mut a = Adapter(
                            17,
                            Some(Old(std::mem::ManuallyDrop::new(io::Error::other(Payload(
                                panic,
                            ))))),
                        );
                        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            if scalar {
                                character(&mut a, ch)
                            } else {
                                string(&mut a, &s)
                            }
                        }));
                        assert!(SINK.lock().unwrap().1.is_empty());
                        assert_eq!(r.is_err(), end == 2 || (end <= 0 && panic));
                        if let Ok(v) = r {
                            assert_eq!(v.is_ok(), end == 1)
                        }
                        assert_eq!(a.0, 17);
                        assert_eq!(DROPS.load(SeqCst), usize::from(end <= 0));
                        let saved = &a.1.as_ref().unwrap().0;
                        match end {
                            -5 => assert_eq!(saved.raw_os_error(), Some(5)),
                            0 => assert_eq!(saved.kind(), io::ErrorKind::WriteZero),
                            _ => assert!(saved.get_ref().unwrap().is::<Payload>()),
                        }
                        let cleanup =
                            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(a)));
                        assert_eq!(cleanup.is_err(), panic && end > 0);
                        assert_eq!(DROPS.swap(0, SeqCst), 1);
                    }
                }
            }
        }
    }
}
