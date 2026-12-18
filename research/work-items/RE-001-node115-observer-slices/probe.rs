#![forbid(unsafe_code)]
use std::{fs::File, hint::black_box, io::BufWriter, ptr::drop_in_place};
#[repr(C)]
struct Stream {
    name: String,
    writer: BufWriter<File>,
    state: [u8; 176 - size_of::<String>() - size_of::<BufWriter<File>>()],
}
#[repr(C)]
struct Observer {
    counters: [u64; 5],
    name: String,
    values: Vec<u64>,
    index: u64,
    times: Vec<u64>,
    limits: [u64; 4],
    current: Option<Stream>,
    previous: Option<Stream>,
    rest: [u64; 13],
}
#[repr(C)]
struct Row(u64, Observer);
const _: () = assert!(size_of::<Row>() == 616);
fn main() {
    black_box(drop_in_place::<Stream> as *const ());
    black_box(drop_in_place::<Observer> as *const ());
    black_box(drop_in_place::<[Row]> as *const ());
}
