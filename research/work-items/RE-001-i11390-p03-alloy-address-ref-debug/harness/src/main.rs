use alloy_primitives::Address;
use core::fmt::Debug;
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[inline(never)]
pub fn addr_ref_dyn_debug(a: &&Address) -> String { let d: &dyn Debug = a; format!("{:?}", d) }
fn main() {
    let a: Address = std::hint::black_box(Address::ZERO);
    let r = std::hint::black_box(&a);
    std::hint::black_box(addr_ref_dyn_debug(&r));
}
