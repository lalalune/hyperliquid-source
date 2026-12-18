#[global_allocator]
static ALLOC: jem_abi::Jemalloc = jem_abi::Jemalloc;
fn main() { std::hint::black_box(alt_state_decode::exercise_all as fn(&[u8])); }
