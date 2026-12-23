//! node #115 0x15b8b50: Keccak-256 of a file read with base::read_file_to_bytes.
use tiny_keccak::Hasher;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// Keccak-256 that takes its input by value (ethers-core keccak256 form): the output
/// buffer is zeroed before the state is set up, and the input is dropped inside.
#[inline]
pub fn keccak256<S: AsRef<[u8]>>(bytes: S) -> [u8; 32] {
    let mut output = [0u8; 32];
    let mut hasher = tiny_keccak::Keccak::v256();
    hasher.update(bytes.as_ref());
    hasher.finalize(&mut output);
    output
}

/// 0x15b8b50. The buffer is moved into the hash, so it is freed before the Ok tag is stored.
pub fn file_keccak256(path: &str) -> anyhow::Result<[u8; 32]> {
    base::read_file_to_bytes(path).map(|bytes| keccak256(bytes))
}

/// A second keccak256::<Vec<u8>> call site in this module. With one call site the hash is
/// inlined before the Ok payload is placed, and the payload is stored after the free (396 bytes).
pub fn keccak256_vec(bytes: Vec<u8>) -> [u8; 32] {
    keccak256(bytes)
}

fn main() {
    use std::hint::black_box;
    black_box(base::io_error_glue());
    black_box(base::read_file_to_string as fn(&str) -> _);
    black_box(keccak256_vec as fn(Vec<u8>) -> [u8; 32]);
    let f = black_box(file_keccak256 as fn(&str) -> anyhow::Result<[u8; 32]>);
    let _ = black_box(f(black_box("")));
}
