#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    std::hint::black_box(core::ptr::drop_in_place::<revm_bytecode::Bytecode> as *const ());
    std::hint::black_box(<revm_bytecode::JumpTable as std::fmt::Debug>::fmt as *const ());
    std::hint::black_box(revm_bytecode::JumpTable::from_slice as *const ());
    std::hint::black_box(revm_bytecode::Bytecode::new_legacy as *const ());
}
