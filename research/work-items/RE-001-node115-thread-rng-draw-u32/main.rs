// Keeps draw::random_u32 alive through the ThinLTO link without calling it.
use std::hint::black_box;

fn main() {
    black_box(draw::random_u32 as *const ());
}
