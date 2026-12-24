//! RE-012 #3927 dec24 wave 17: `DB::open` and `DB::open_for_read_only` of rocksdb 0.21.0. See ../../README.md.
//! The node code around the two calls is a stand-in; only the rocksdb functions are compared.
mod jem_shim;
use rocksdb::{Error, Options, DB};
use std::future::Future;
use std::hint::black_box as bb;
use std::path::{Path, PathBuf};
use std::pin::pin;
use std::task::{Context, Poll, Waker};

#[global_allocator]
static ALLOC: jem_shim::Jemalloc = jem_shim::Jemalloc;

/// Callers are async bodies: the compiler does not inline `DB::open` into them, so it stays one function.
async fn open(options: &Options, path: &PathBuf) -> Result<DB, Error> {
    let db = DB::open(options, path);
    if db.is_err() {
        eprintln!("open");
    }
    db
}

async fn open_for_read_only(options: &Options, path: PathBuf) -> Result<DB, Error> {
    let db = DB::open_for_read_only(options, path, true);
    if db.is_err() {
        eprintln!("read only");
    }
    db
}

/// Users of the `io::Error` vtable, which keep the drop glue of `io::Error` a function that takes a pointer.
macro_rules! io_user {
    ($($name:ident $value:literal),*) => {$(
        mod $name {
            #[inline(never)]
            pub fn remove(path: &std::path::Path) -> Result<u32, Box<dyn std::error::Error + Send + Sync>> {
                std::fs::remove_file(path)?;
                Ok($value)
            }
        }
    )*};
}
io_user!(first 0, second 1, third 2);

fn run<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    let mut context = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(out) = future.as_mut().poll(&mut context) {
            return out;
        }
    }
}

fn main() {
    let path = Path::new("y");
    bb(first::remove(path).is_ok());
    bb(second::remove(path).is_ok());
    bb(third::remove(path).is_ok());
    let mut options = Options::default();
    options.create_if_missing(true);
    let path: PathBuf = std::env::args().next().unwrap().into();
    bb(run(bb(open(&options, &path))).is_ok());
    bb(run(bb(open_for_read_only(&options, path.clone()))).is_ok());
}
