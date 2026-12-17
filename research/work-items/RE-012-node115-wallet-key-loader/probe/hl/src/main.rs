use std::hint::black_box;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[no_mangle]
#[inline(never)]
pub fn opaque(p: *const u8) {
    if black_box(p as usize) == 1 {
        panic!()
    }
}

fn main() {
    black_box(base::other_error as *const ());
    black_box(base::wallet_from_key as *const ());
    black_box(node::hl_node::wallet as *const ());
    black_box(node::hl_node::other as *const ());
}
