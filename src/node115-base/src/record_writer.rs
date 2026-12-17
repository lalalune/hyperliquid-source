// Node #115 line stream preparation (0x14c3b30) and write path (0x14c37f0).
use crate::{cadence::FlushGate, liner::Liner};
use chrono::NaiveDateTime;
use std::io::Write;
use std::path::Path;

// At 0x1500a60 only a failing second metadata probe forces the
// argument cache. The returned string is discarded.
#[inline(never)]
fn is_dir(candidate: &str) -> bool {
    if !Path::new(candidate).exists() {
        return false;
    }
    match std::fs::metadata(candidate) {
        Ok(info) => info.is_dir(),
        Err(_error) => {
            let _ = crate::build_mode::cached_arguments();
            false
        }
    }
}

/// Prepare the parent selected by the path helper at 0x15020f0.
#[inline(never)]
pub fn ensure_dirs(path: &str) -> anyhow::Result<()> {
    let dir = Path::new(path)
        .parent()
        .and_then(Path::to_str)
        .unwrap_or(path);
    if !is_dir(dir) {
        std::fs::create_dir_all(dir)
            .map_err(|error| anyhow::anyhow!("ensure_dirs {dir}: {error}"))?;
    }
    Ok(())
}

/// A prepared output stream and its independent flush timestamp.
/// Releasing a prepared stream also requests a flush. This can open a
/// previously unused file and can panic if the initial open fails.
#[derive(Debug)]
#[repr(C)]
pub struct RecordWriter {
    stream: Liner,
    gate: FlushGate,
}

impl RecordWriter {
    /// Prepare directories now and defer opening the file until first use.
    ///
    /// # Panics
    ///
    /// Directory preparation failed or the configured flush interval is invalid.
    #[must_use]
    pub fn open(path: String) -> Self {
        ensure_dirs(&path).unwrap();
        // The unwind at 0x14c3c26 releases the path and an empty buffer.
        // Constructing Liner earlier would flush and open the file on panic.
        Self {
            gate: FlushGate::configured(),
            stream: Liner::new(path),
        }
    }

    /// Append the supplied bytes verbatim. The caller supplies any line ending.
    /// The target discards write errors, still advances the time gate, and
    /// discards flush errors. A return from this method gives no durability guarantee.
    ///
    /// # Panics
    ///
    /// The initial file open failed.
    pub fn write_record(&mut self, time: &NaiveDateTime, record: &[u8]) {
        if let Err(error) = self.stream.writer().write_all(record) {
            drop(error);
        }
        if self.gate.tick(time) {
            self.flush();
        }
    }

    /// Request a flush independently of the periodic gate.
    pub fn flush(&mut self) {
        self.stream.flush();
    }
}
