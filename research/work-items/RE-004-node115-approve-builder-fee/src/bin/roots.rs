//! Entry points kept alive for the offline comparison. The program is not run.
use approve_builder_fee::{approve_builder_fee, entry_of, remove_user, set};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    for f in [approve_builder_fee as *const (), entry_of as _, remove_user as _, set as _] {
        std::hint::black_box(f);
    }
}
