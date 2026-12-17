#![forbid(unsafe_code)]
use chrono::NaiveDateTime;
use std::{fs::File, hint::black_box, io::BufWriter, mem::offset_of};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

// Flat construction view. The result is only inspected as compiler output.
// The operational writer owns the flush-on-drop policy after construction.
struct Prepared {
    writer: Option<BufWriter<File>>,
    path: String,
    interval: f64,
    last: Option<NaiveDateTime>,
}

const _: () = {
    assert!(size_of::<Prepared>() == 80);
    assert!(offset_of!(Prepared, writer) == 24);
    assert!(offset_of!(Prepared, path) == 0);
    assert!(offset_of!(Prepared, interval) == 56);
    assert!(offset_of!(Prepared, last) == 64);
};

fn open(path: String) -> Prepared {
    node115_base::record_writer::ensure_dirs(&path).unwrap();
    Prepared {
        writer: None,
        path,
        interval: *rate::PERIOD,
        last: None,
    }
}

fn main() {
    black_box(open as *const ());
    black_box(std::ptr::drop_in_place::<Option<BufWriter<File>>> as *const ());
}
