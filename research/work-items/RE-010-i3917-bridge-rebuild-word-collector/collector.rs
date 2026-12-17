//! Independently authored reachability harness for the bridge ABI word collector.
//! Rust alloc supplies the licensed iterator implementation. No target bytes.
#[global_allocator]
static ALLOCATOR: bridge_allocator::Jemalloc = bridge_allocator::Jemalloc;

pub type Words = std::iter::Flatten<std::vec::IntoIter<[u8; 32]>>;
#[no_mangle]
pub static COLLECT_WORDS: fn(Words) -> Vec<u8> = Vec::<u8>::from_iter;
