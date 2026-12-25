#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use std::hint::black_box;
#[inline(never)]
fn conv(e: hyper::Error) -> anyhow::Error { e.into() }
fn main() {
    let r: Result<hyper::body::Bytes, hyper::Error> = black_box(None::<Result<hyper::body::Bytes, hyper::Error>>).unwrap();
    if let Err(e) = r { let a = conv(e); println!("{a} {:?}", a.downcast_ref::<hyper::Error>().is_some()); }
}
