#![forbid(unsafe_code)]
use snapshot_scalars::Sink;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[path = "../../../src/node115-db/src/root_dispatch.rs"]
pub mod root_dispatch;
#[path = "../../../src/node115-db/src/root_scalars.rs"]
pub mod root_scalars;
#[path = "../../../src/node115-db/src/snapshot_root.rs"]
pub mod snapshot_root;
type Node = snapshot_root::SnapshotRoot<Sink>;
type Outcome = Result<(), root_dispatch::VisitError>;

pub mod visitors {
    use super::*;
    #[inline(never)]
    pub fn byte(v: &u8, root: &mut Node) -> Outcome {
        root_scalars::byte(v, root)
    }
    #[inline(never)]
    pub fn word(v: &u64, root: &mut Node) -> Outcome {
        root_scalars::word(v, root)
    }
    #[inline(never)]
    pub fn double(v: &f64, root: &mut Node) -> Outcome {
        root_scalars::double(v, root)
    }
}

fn main() {
    std::hint::black_box((
        snapshot_scalars::stream as fn(&mut _, &[_]) -> _,
        visitors::byte as fn(&u8, &mut Node) -> _,
        visitors::word as fn(&u64, &mut Node) -> _,
        visitors::double as fn(&f64, &mut Node) -> _,
    ));
}
