// src/node115-base/src/liner.rs without the `#[inline]` of `flush` and `drop`: with them (feature neg_inline) the drops in
// other crates call `writer` through the GOT, which #115 does not do.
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

    #[cfg_attr(feature = "neg_inline", inline)]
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
    #[cfg_attr(feature = "neg_inline", inline)]
    fn drop(&mut self) {
        self.flush();
    }
}

/// Its address is taken in the unit of `flush`; elsewhere the error would be passed by value.
#[inline(never)]
pub fn error_drop() -> *const () {
    std::ptr::drop_in_place::<std::io::Error> as *const ()
}
