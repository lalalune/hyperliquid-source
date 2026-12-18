#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use hl_pn_l1::pn::Meta;
#[path = "../../../src/node115-assets/src/perp_notional/native.rs"]
mod native;
use native::*;
#[no_mangle]
#[inline(never)]
pub fn upper_notional(meta: &Meta, q: NotionalRow) -> Result<(), NotionalFailure> {
    q.check(|owner, asset, factor| meta.notional_cap(owner, asset, factor))
}
fn main() {
    std::hint::black_box(upper_notional as *const ());
}
