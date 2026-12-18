// Retain both allocation error modes on the 64-byte bucket model.
use foldhash::fast::RandomState;
use std::collections::HashMap;
use std::hint::black_box;

#[global_allocator]
static GLOBAL: jem_abi::Jemalloc = jem_abi::Jemalloc;

type Block = (u64, u64, u64, u64);
type Table = HashMap<Block, [u64; 4], RandomState>;

fn main() {
    black_box(Table::reserve as *const ());
    black_box(Table::try_reserve as *const ());
    black_box(Table::insert as *const ());
    black_box(HashMap::<u64, u64, RandomState>::reserve as *const ());
}
