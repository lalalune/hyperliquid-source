#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[path = "../../../src/node115-assets/src/perp_admission/activation.rs"]
mod activation;
use activation::{CompactActivation, ExtendedActivation};

#[no_mangle]
#[inline(never)]
pub fn compact_activation(owner: &CompactActivation) -> u8 {
    owner.status()
}

#[no_mangle]
#[inline(never)]
pub fn extended_activation(owner: &ExtendedActivation) -> u8 {
    owner.status()
}

fn main() {
    std::hint::black_box(compact_activation as fn(&CompactActivation) -> u8);
    std::hint::black_box(extended_activation as fn(&ExtendedActivation) -> u8);
}
