#![forbid(unsafe_code)]
use std::{fs::File, hint::black_box, io::BufWriter};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    black_box(std::ptr::drop_in_place::<Option<BufWriter<File>>> as *const ());
    let path = std::env::args().nth(1).unwrap();
    let f = File::create_new(&path).unwrap();
    drop(black_box(Some(BufWriter::with_capacity(16384, f))));
    drop(black_box(None::<BufWriter<File>>));
    assert_eq!(std::fs::metadata(path).unwrap().len(), 0);
    println!("Empty buffered file and absent file released.");
}
