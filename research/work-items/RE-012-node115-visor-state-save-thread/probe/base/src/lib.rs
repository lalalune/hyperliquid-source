//! Helpers the visor-state save thread calls, as separate crate items.
pub use anyhow::Error;
use std::hint::black_box;

extern "Rust" {
    fn opaque(p: *const u8);
}

#[derive(Clone, Copy)]
pub struct Stamp {
    pub date: i32,
    pub secs: u32,
    pub frac: u32,
}

/// 0xb0 bytes with out-of-line drop glue, as at 0x5a4d200.
pub struct DailyLiner {
    pub dir: String,
    pub names: Vec<String>,
    pub pending: Option<Vec<u8>>,
    pub file: Option<std::io::BufWriter<std::fs::File>>,
    pub words: [u64; 8],
    pub fd: i32,
    pub hourly: bool,
    pub flag: bool,
}

/// Stand-in for 0x14c3950 and 0x1533e80.
#[inline(never)]
pub fn flush_pending(p: &Vec<u8>) -> Option<Error> {
    unsafe { opaque(p.as_ptr()) };
    if black_box(false) { Some(anyhow::anyhow!("no")) } else { None }
}

impl Drop for DailyLiner {
    fn drop(&mut self) {
        if let Some(p) = &self.pending {
            if let Some(e) = flush_pending(p) {
                drop(e);
            }
        }
    }
}

impl DailyLiner {
    /// Stand-in for 0x1546700.
    #[inline(never)]
    pub fn new(name: &str) -> Self {
        unsafe { opaque(name.as_ptr()) };
        black_box(DailyLiner { dir: name.to_string(), names: Vec::new(), pending: None, file: None, words: [0; 8], fd: 0, hourly: false, flag: false })
    }

    /// Stand-in for 0x1546000.
    #[inline(never)]
    pub fn into_hourly(mut self) -> Self {
        unsafe { opaque(self.dir.as_ptr()) };
        self.hourly = true;
        black_box(self)
    }

    /// Stand-in for 0x4e3fe00.
    #[inline(never)]
    pub fn write_line<T>(&mut self, item: &T) -> Stamp {
        unsafe { opaque(item as *const T as *const u8) };
        black_box(Stamp { date: self.fd, secs: 1, frac: 2 })
    }
}

/// Stand-in for 0x15d63c0.
#[inline(never)]
pub fn spawn_named(name: &str, f: Box<dyn FnOnce() + Send + 'static>) {
    let name = name.to_string();
    std::thread::Builder::new().name(name).spawn(f).unwrap();
}
