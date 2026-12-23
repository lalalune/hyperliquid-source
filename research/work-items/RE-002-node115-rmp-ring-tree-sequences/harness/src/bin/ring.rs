//! The same maps with the ring read through its two slices.
use rmp_ring_tree::*;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    flat! {
        RingMap<User, Unvalidated<Set<u32>>>;
        RingMap<Id, Unvalidated2<Set<u32>>>;
        RingMap<Id, Sides<Volume>>;
        RingMap<User, Sides2<Volume>>;
        RingMap<TokenId, usize>;
        RingMap<User, Set<u64>>;
        RingMap<Text, Option<u64>>;
        RingMap<Text, u32>;
        RingMap<Text, MarginMode>;
        RingMap<u32, N8>;
        RingMap<User, N10>;
        RingMap<u64, Set<User>>;
        RingMap<User, f64>;
        RingMap<Id, f64>;
        RingMap<Id, u32>;
        RingMap<User, u32>;
    }
}
