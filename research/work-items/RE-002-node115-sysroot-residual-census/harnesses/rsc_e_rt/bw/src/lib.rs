//! Single-module crate: BufWriter<File> plus io::Result::expect in the same CGU, so
//! drop_in_place<io::Error> is address-taken by the `&dyn Debug` vtable (as at 0x63fd838 in #115).
#![forbid(unsafe_code)]
use std::fs::File;
use std::io::{BufWriter, Write};
pub fn run(p: &str, data: &[u8]) {
    let mut w = BufWriter::new(File::create(p).expect("create"));
    w.write_all(data).expect("write");
    w.flush().expect("flush");
}
