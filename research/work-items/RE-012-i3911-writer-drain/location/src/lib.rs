include!("../../../RE-012-i3911-delay-table/location/src/lib.rs");

use std::num::NonZeroI32;
#[derive(Clone, Copy)]
pub struct Stamp(pub NonZeroI32, pub u32, pub u32);
pub struct Liner {
    pub stream: Option<Writer>,
    pub dir: String,
    pub guard: (String, [usize; 3]),
    pub day: NonZeroI32,
    pub last: Stamp,
    pub hour: Option<u8>,
    pub extra: u8,
}
#[repr(C)]
pub struct Writer(pub inner::Liner, pub [u64; 3]);
pub static ENABLED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
#[inline(never)]
pub fn now() -> Stamp {
    assert!(std::hint::black_box(true));
    std::hint::black_box(Stamp(NonZeroI32::MIN, 0, 0))
}
#[inline(never)]
pub fn tick(g: &mut [u64; 4], now: &Stamp) -> bool {
    std::hint::black_box((g, now));
    std::hint::black_box(true)
}
#[inline(never)]
pub fn rotate(l: &Liner, t: &Stamp) -> Option<(NonZeroI32, Option<u8>, String)> {
    std::hint::black_box((l, t));
    std::hint::black_box(None)
}
#[inline(never)]
pub fn open(s: String) -> Writer {
    assert!(std::hint::black_box(true));
    std::hint::black_box(Writer(inner::Liner::new(s), [0; 3]))
}

pub mod inner {
    // File writer initialized at node #115 0x14c3950 (base/src/liner.rs:75:29).
    use std::fs::{File, OpenOptions};
    use std::io::BufWriter;

    /// A stream with a fixed UTF-8 file name. The first write or flush can open it.
    /// Drop requests a flush even for an unused path, so the initial open can
    /// panic at release. The optional writer is released before the path.
    #[derive(Debug)]
    pub struct Liner {
        writer: Option<BufWriter<File>>,
        path: String,
    }

    impl Liner {
        #[must_use]
        pub fn new(path: String) -> Self {
            Self { path, writer: None }
        }

        /// Reuse the current writer or open the file for append with a 16 KiB buffer.
        ///
        /// # Panics
        ///
        /// The target reports the path and I/O error if the open fails.
        #[inline]
        pub fn writer(&mut self) -> &mut BufWriter<File> {
            let writer = &mut self.writer;
            let path = &self.path;
            writer.get_or_insert_with(|| {
                let file = OpenOptions::new()
                    .append(true)
                    .create(true)
                    .open(path.clone())
                    .unwrap_or_else(|error| panic!("{path}: {error}"));
                BufWriter::with_capacity(16 * 1024, file)
            })
        }

        #[inline]
        pub(crate) fn flush(&mut self) {
            use std::io::Write;
            if let Err(error) = self.writer().flush() {
                drop(error);
            }
        }
    }

    // Both replacement paths (0x154f2a0 and 0x4e507b0) obtain the lazy
    // writer before releasing the buffer, even when no record was written.
    impl Drop for Liner {
        #[inline]
        fn drop(&mut self) {
            self.flush();
        }
    }
}
