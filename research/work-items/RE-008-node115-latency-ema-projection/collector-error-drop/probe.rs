use std::{fmt, io::Error};

#[repr(C)]
pub struct Adapter<'a> {
    output: &'a mut String,
    formatter: &'a mut (),
    error: Option<Error>,
}

impl fmt::Write for Adapter<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.output.push_str(s);
        Ok(())
    }
}

#[no_mangle]
pub fn erase<'a>(adapter: &'a mut Adapter<'_>) -> &'a mut dyn fmt::Write {
    adapter
}

// Give rustc additional owners of the same error to share its drop glue.
pub fn release_pair(pair: (usize, Error)) {
    drop(pair)
}
pub fn release_triple(triple: (usize, usize, Error)) {
    drop(triple)
}

#[test]
fn ownership() {
    use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
    static COUNT: AtomicUsize = AtomicUsize::new(0);
    #[derive(Debug)]
    struct Marker;
    impl fmt::Display for Marker {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("marker")
        }
    }
    impl std::error::Error for Marker {}
    impl Drop for Marker {
        fn drop(&mut self) {
            COUNT.fetch_add(1, Relaxed);
        }
    }
    assert_eq!(std::mem::offset_of!(Adapter<'_>, error), 16);
    for (error, count) in [
        (None, 0),
        (Some(Error::from_raw_os_error(2)), 0),
        (Some(Error::other(Marker)), 1),
    ] {
        let mut text = String::new();
        let mut adapter = Adapter {
            output: &mut text,
            formatter: &mut (),
            error,
        };
        erase(&mut adapter).write_char('T').unwrap();
        drop(adapter);
        assert_eq!(COUNT.load(Relaxed), count);
        assert_eq!(text, "T");
    }
}
