//! node 115 0x1569d40 and 0x1538160: drop glue of the 0xb0-byte base process entry.
//! Field names are stand-ins; the dropped fields, their offsets and their drop order follow the 115 drop body.
use std::process::Child;
use std::time::Duration;

pub struct Entry {
    pub name: String,
    pub args: Vec<String>,
    #[cfg(not(feature = "order"))]
    pub hook: Box<dyn Fn() + Send>,
    pub child: Option<Child>,
    /// Control: the hook declared after the child, so it is dropped after it.
    #[cfg(feature = "order")]
    pub hook: Box<dyn Fn() + Send>,
    pub log: String,
    pub delay: Duration,
    pub x: u64,
    pub y: u64,
    pub restarts: u64,
    pub a: u32,
    pub b: u32,
    pub c: u32,
    pub mode: u8,
    pub kind: u8,
}

#[inline(never)]
pub fn keep(e: Entry) {
    drop(e)
}

#[inline(never)]
pub fn keep2(e: Entry, f: Entry) {
    drop(f);
    drop(e)
}
