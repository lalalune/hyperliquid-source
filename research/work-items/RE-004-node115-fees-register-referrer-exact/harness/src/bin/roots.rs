//! Entry points kept alive for the offline comparison. The program is not run.
use register_referrer::{discard, entry_of, forget, owner, record, remove_user, set_referrer};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    for f in [
        register_referrer::register::register_referrer as *const (),
        set_referrer as *const (),
        entry_of as _,
        remove_user as _,
        discard as _,
        forget as _,
        owner as _,
        record as _,
    ] {
        std::hint::black_box(f);
    }
}
