#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    #[cfg(wrapper)]
    std::hint::black_box(short_string::try_pack_short_string as fn(&str) -> Option<u128>);
    std::hint::black_box(short_string::short_string_pack_rec as fn(&[u8], usize) -> u128);
}
