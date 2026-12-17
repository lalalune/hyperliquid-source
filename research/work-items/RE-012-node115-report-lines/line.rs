// Compile-only roots. The poll callers do not read the timestamp return slot.
// Preserve the Rust ABI for that slot in all three specializations.
#![forbid(unsafe_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
mod logs {
    use net_utils::tcp::{Direction, asynchronous::Key};
    use node115_base::{daily_liner::DailyLiner, time::utc_now};
    use serde::{Serialize, Serializer};
    use std::hint::black_box;

    include!(env!("REPORT_BODIES"));

    #[inline(never)]
    pub fn roots() {
        type Writer<T> = fn(&mut DailyLiner, T) -> chrono::NaiveDateTime;
        black_box((
            write as Writer<Vec<(RegistryKey, f64)>>,
            write as Writer<Vec<(RegistryKey, u64, u64, f64)>>,
            write as Writer<(u64, u64, f64)>,
        ));
    }
}
fn main() {
    logs::roots();
    node115_base::retain();
}
