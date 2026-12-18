fn main() {
    std::hint::black_box(core::ptr::drop_in_place::<revm_bytecode::Bytecode> as *const ());
}

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
