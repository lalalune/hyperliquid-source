extern crate small_map;
mod heap {
    #[global_allocator]
    static HEAP: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
}
use alt_state_decode::{CValidator, UniqueKeyState};
type Tracker = UniqueKeyState<(), CValidator, CValidator, ()>;
const _: () = assert!(size_of::<Tracker>() == 40);
pub fn tracker(v: Vec<((), Tracker)>) -> Option<small_map::SmallMap<(), Tracker>> {
    small_map::build(v)
}
