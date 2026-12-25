//! Vote trackers with the two-slice ring.
use rmp_ring_tree::{ring_votes::*, *};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    flat! {
        RingMap<(), ValueState<Y32, Y20>>; RingMap<(), ValueState<Y20, Z20>>; RingMap<(), UniqueKeyState<(), Y32, Y20>>;
        RingMap<(), ValueState<Y32, Y12>>; RingMap<Hash, ValueState<Y32, Y20>>;
    }
    plain! {
        RingMap<(), ValueState<Y32, Y20>>; RingMap<(), ValueState<Y20, Z20>>; RingMap<(), UniqueKeyState<(), Y32, Y20>>;
        RingMap<(), ValueState<Y32, Y12>>; RingMap<Hash, ValueState<Y32, Y20>>;
    }
}
