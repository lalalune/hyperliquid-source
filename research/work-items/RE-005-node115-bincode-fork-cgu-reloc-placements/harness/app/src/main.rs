#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
fn sink(x: &dyn core::fmt::Display) -> usize {
    format!("{x}").len()
}

fn main() {
    let e = bincode_cgu_lib::DecodeError::Io {
        inner: std::io::Error::new(std::io::ErrorKind::Other, String::from("x")),
        additional: 1,
    };
    let n = sink(&e);
    let _ = std::hint::black_box(n);
    drop(e);
    bincode_cgu_lib::force_drop_io_err(std::io::Error::new(
        std::io::ErrorKind::Other,
        String::from("y"),
    ));
    let bx: Box<dyn core::fmt::Debug> =
        Box::new(std::io::Error::new(std::io::ErrorKind::Other, String::from("z")));
    let _ = std::hint::black_box(&bx);
    drop(bx);
}
