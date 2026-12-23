// Reuse the #115 admission model's Inner and Res declarations via verify.py.
include!("types.rs");
include!("allocator.rs");

// ABI stand-in only. The checked access can unwind. Taking its address
// preserves a variable first argument in the local helper.
#[inline(never)]
fn external_id(kind: usize, index: usize, table: &[u32; 32]) -> u32 {
    table[index].wrapping_add(kind as u32)
}

#[no_mangle]
pub fn wrap(failure: Inner, index: usize, table: &[u32; 32]) -> Res {
    Res::A {
        e: failure,
        asset: external_id(1, index, table),
    }
}

fn main() {
    std::hint::black_box(wrap as *const ());
    std::hint::black_box(external_id as *const ());
}
