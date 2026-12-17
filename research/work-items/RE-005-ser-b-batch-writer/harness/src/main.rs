use bincode_fork::{batch, Encode, SizeWriter, VecWriter};
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    black_box(batch::encode as fn(&[batch::Entry<'_>]) -> _);
    black_box(<batch::Entry<'_> as Encode>::encode::<SizeWriter> as fn(_, _) -> _);
    black_box(<batch::Entry<'_> as Encode>::encode::<VecWriter> as fn(_, _) -> _);
}
