use node115_base::curl::{Body, Request, Temporary};
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
struct Temp;
impl Temporary for Temp {
    fn suffix() -> String {
        backend::suffix()
    }
    fn remove(path: &str) -> anyhow::Result<bool> {
        backend::remove(path)
    }
}
enum Four {
    A,
    B,
    C,
    D,
}
struct Empty;
impl Body for Empty {
    #[track_caller]
    #[inline(never)]
    fn write(&self, path: &str) -> anyhow::Result<()> {
        black_box((self, path, std::panic::Location::caller()));
        if black_box(false) {
            panic!()
        }
        black_box(Ok(()))
    }
}
impl Body for Four {
    #[track_caller]
    #[inline(never)]
    fn write(&self, path: &str) -> anyhow::Result<()> {
        black_box((self, path, std::panic::Location::caller()));
        if black_box(false) {
            panic!()
        }
        black_box(Ok(()))
    }
}
fn main() {
    black_box(Four::write as *const ());
    black_box(Empty::write as *const ());
    black_box(Request::<Four>::prepare::<Temp> as *const ());
    black_box(Request::<Empty>::prepare::<Temp> as *const ());
}
