//! node 115 0x1569a60: drop glue of Mutex<Option<BufWriter<File>>> (the mutex at +0, the optional writer at +8).
//! keep owns the value so the glue is a function of its own; put gives flush_buf a second caller; roots takes the
//! addresses of BufWriter::flush and of the io::Error glue so that the error is dropped through its address.
use std::fs::File;
use std::io::BufWriter;

pub type Sink = std::sync::Mutex<Option<BufWriter<File>>>;

#[inline(never)]
pub fn keep(e: Sink) {
    drop(e)
}

#[inline(never)]
pub fn roots() {
    use std::io::Write;
    std::hint::black_box(BufWriter::<File>::flush as fn(&mut BufWriter<File>) -> std::io::Result<()>);
    std::hint::black_box(std::ptr::drop_in_place::<Sink> as *const ());
    std::hint::black_box(std::ptr::drop_in_place::<std::io::Error> as *const ());
}

#[inline(never)]
pub fn put(m: Sink, b: &[u8]) {
    use std::io::Write;
    if let Some(w) = m.lock().unwrap().as_mut() {
        let _ = w.write_all(b);
        let _ = w.flush();
    }
}
