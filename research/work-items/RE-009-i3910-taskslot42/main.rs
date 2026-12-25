// MIT. A compiler root for the library, captured before linking.
#[global_allocator]
static ALLOC: jem_abi::Jemalloc = jem_abi::Jemalloc;

fn main() {
    std::hint::black_box(rangecrate::spawn as fn(_, _, _) -> _);
    std::hint::black_box(std::mem::drop::<rangecrate::arch::BlockReader> as fn(_));
}
