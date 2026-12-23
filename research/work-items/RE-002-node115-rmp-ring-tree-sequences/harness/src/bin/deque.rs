//! Maps that also occur inside a flattened struct: their pair writer is shared.
use rmp_ring_tree::*;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    flat! {
        DequeMap<User, Unvalidated<Set<u32>>>;
        DequeMap<Id, Unvalidated2<Set<u32>>>;
        DequeMap<Id, Sides<Volume>>;
        DequeMap<User, Sides2<Volume>>;
        DequeMap<TokenId, usize>;
        DequeMap<User, Set<u64>>;
        DequeMap<Text, Option<u64>>;
        DequeMap<Text, u32>;
        DequeMap<Text, MarginMode>;
        DequeMap<u32, N8>;
        DequeMap<User, N10>;
        DequeMap<u64, Set<User>>;
        DequeMap<User, f64>;
        DequeMap<Id, f64>;
        DequeMap<Id, u32>;
        DequeMap<User, u32>;
    }
}
