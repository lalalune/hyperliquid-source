use std::io::{self, Write};
pub struct Sink;
impl Write for Sink {
    #[inline]
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        #[cfg(test)]
        use checks::{__errno_location, write};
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
#[no_mangle]
pub fn report(sink: &mut Sink, args: std::fmt::Arguments<'_>) -> io::Result<()> {
    sink.write_fmt(args)
}

#[cfg(test)]
mod checks {
    use super::*;
    use std::sync::Mutex;
    const MESSAGE: &str = "fatal runtime error: thread result panicked on drop, aborting\n";
    static STEPS: Mutex<Vec<isize>> = Mutex::new(vec![]);
    static OFFSET: Mutex<usize> = Mutex::new(0);
    static ERRNO: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);
    pub unsafe fn __errno_location() -> *const i32 {
        ERRNO.as_ptr()
    }
    pub unsafe fn write(fd: i32, data: *const u8, n: usize) -> isize {
        assert_eq!(fd, 2);
        let mut offset = OFFSET.lock().unwrap();
        assert_eq!(
            std::slice::from_raw_parts(data, n),
            &MESSAGE.as_bytes()[*offset..]
        );
        let step = STEPS.lock().unwrap().remove(0);
        if step < 0 {
            ERRNO.store(-step as i32, std::sync::atomic::Ordering::Relaxed);
            -1
        } else {
            *offset += step as usize;
            step
        }
    }
    #[test]
    fn retries() {
        assert_eq!(MESSAGE.len(), 62);
        for n in 1..62 {
            for end in [62 - n, 0, -5] {
                *OFFSET.lock().unwrap() = 0;
                *STEPS.lock().unwrap() = vec![-4, n, -4, end];
                let result = report(
                    &mut Sink,
                    format_args!("fatal runtime error: thread result panicked on drop, aborting\n"),
                );
                match end {
                    0 => assert_eq!(result.unwrap_err().kind(), io::ErrorKind::WriteZero),
                    -5 => assert_eq!(result.unwrap_err().raw_os_error(), Some(5)),
                    _ => result.unwrap(),
                }
                assert!(STEPS.lock().unwrap().is_empty());
                assert_eq!(
                    *OFFSET.lock().unwrap(),
                    if end > 0 { 62 } else { n as usize }
                );
            }
        }
        report(&mut Sink, format_args!("")).unwrap();
    }
}
