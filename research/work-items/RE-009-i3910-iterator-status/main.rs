//! Keep both published iterator status methods available for static comparison.
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use rocksdb::{DBRawIterator, DBWALIterator, Error};

fn main() {
    std::hint::black_box(DBRawIterator::status as fn(&DBRawIterator<'static>) -> Result<(), Error>);
    std::hint::black_box(DBWALIterator::status as fn(&DBWALIterator) -> Result<(), Error>);
}
