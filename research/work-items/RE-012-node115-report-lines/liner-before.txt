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
