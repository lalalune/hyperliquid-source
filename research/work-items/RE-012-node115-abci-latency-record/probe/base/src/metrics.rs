use crate::opaque;
use std::{panic::Location, sync::atomic::AtomicBool};

pub static FLUSH: AtomicBool = AtomicBool::new(false);

/// 0x260 bytes. The content is not claimed.
pub struct Histogram(pub [u64; 0x260 / 8]);

impl Histogram {
    /// Stand-in for 0x1547530.
    #[inline(never)]
    #[track_caller]
    pub fn observe(&mut self, value: f64, count: usize) {
        let text = format!("{value}{count}{}", Location::caller());
        self.0[0] += text.len() as u64;
        unsafe { opaque(text.as_ptr()) }
    }
}

/// A second unit that drops an I/O error keeps its drop glue shared.
#[inline(never)]
pub fn discard(path: &str) {
    for name in [path, "."] {
        let _ = std::fs::remove_file(name);
        let _ = std::fs::remove_dir(name);
    }
}

crate::filler!(f0 3 f1 4 f2 5 f3 6 f4 7 f5 8 f6 9 f7 10 f8 11 f9 12);
