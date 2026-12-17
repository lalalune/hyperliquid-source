#![forbid(unsafe_code)]
use tracker_name::Sink;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[path = "../../../src/node115-db/src/root_dispatch.rs"]
pub mod root_dispatch;
#[path = "../../../src/node115-db/src/snapshot_root.rs"]
pub mod snapshot_root;
#[path = "../../../src/node115-db/src/tracker_name.rs"]
pub mod fields;

use root_dispatch::RootInput;
fn main() {
    std::hint::black_box((
        tracker_name::stream as fn(&mut _, &[_]) -> _,
        &fields::TrackerName(String::new()) as &dyn RootInput<Sink>,
        &fields::Marker as &dyn RootInput<Sink>,
    ));
}
