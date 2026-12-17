//! Link root: installs the jemalloc global allocator used by node #115. Not compared.
#![forbid(unsafe_code)]

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let bytes = std::hint::black_box(vec![0x80u8]);
    std::hint::black_box(l1sh_user::decode(&bytes));
}
