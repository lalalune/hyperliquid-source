//! Compiler inputs only. The probe has no native database implementation.
#![forbid(unsafe_code)]
use rocksdb::DB;
use std::hint::black_box;
use std::path::Path;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

// Keep the by-reference io::Error destructor available in the same codegen unit.
// A distinct monomorphization carries this constraint, neither measured entry
// receives it. No function pointer in this probe is invoked.
struct OwnedPath(String);

impl AsRef<Path> for OwnedPath {
    #[inline(always)]
    fn as_ref(&self) -> &Path {
        black_box(std::ptr::drop_in_place::<std::io::Error> as *const ());
        self.0.as_ref()
    }
}

fn main() {
    black_box(DB::open::<&String> as *const ());
    black_box(DB::open::<OwnedPath> as *const ());
    black_box(DB::open_for_read_only::<String> as *const ());
}
