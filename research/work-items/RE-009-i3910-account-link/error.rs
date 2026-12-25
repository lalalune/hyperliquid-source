// Preserve the monomorphic rmp-serde conversion as a separate function.
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use revm_bytecode::BytecodeDecodeError;

fn main() {
    std::hint::black_box(
        <rmp_serde::decode::Error as serde::de::Error>::custom::<BytecodeDecodeError>
            as fn(BytecodeDecodeError) -> rmp_serde::decode::Error,
    );
}
