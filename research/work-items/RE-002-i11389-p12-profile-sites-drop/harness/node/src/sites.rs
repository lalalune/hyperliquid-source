//! HashMap<CodeLocation, Observer> of the profiled lock sites; Observer has the 608-byte
//! layout of RE-001-node115-driver-timing with the rolling record writer of this probe.
use base::records::Writer;
use std::collections::{HashMap, VecDeque};
use std::hash::{BuildHasherDefault, DefaultHasher};

#[repr(C)]
pub struct Observer {
    secondary: Option<f64>,
    last: Option<(u64, u64)>,
    name: String,
    recent: VecDeque<f64>,
    samples: Vec<f64>,
    pending: [u64; 4],
    first: Option<Writer>,
    second: Option<Writer>,
    limit: usize,
    totals: [u64; 3],
    threshold: f64,
    period: f64,
    anchor: [u32; 3],
    cap: usize,
    date: i32,
    day: [u32; 3],
    window: [u32; 3],
    scaled: bool,
    mode: bool,
}
const _: () = {
    assert!(size_of::<Observer>() == 608);
    assert!(std::mem::offset_of!(Observer, first) == 0x98);
    assert!(std::mem::offset_of!(Observer, second) == 0x148);
};

/// node115_base::lock_id::CodeLocation: file, line, column.
pub struct CodeLocation {
    pub file: &'static str,
    pub line: u32,
    pub column: u32,
}

pub type Sites = HashMap<CodeLocation, Observer, BuildHasherDefault<DefaultHasher>>;

#[inline(never)]
pub unsafe fn sites(a: [*mut Sites; 2]) {
    for at in a {
        std::ptr::drop_in_place(at);
    }
}
