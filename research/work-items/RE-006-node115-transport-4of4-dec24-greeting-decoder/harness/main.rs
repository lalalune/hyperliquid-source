//! Keeps the greeting decoder over a byte slice. Only compiled, never run.
use codec::{Decode, SliceReader};
use types::{NeighbourOfTheGreeting, TcpGreeting};

#[global_allocator]
static HEAP: heap::J = heap::J;

fn main() {
    std::hint::black_box(TcpGreeting::decode::<SliceReader<'_>> as *const ());
    std::hint::black_box(NeighbourOfTheGreeting::decode::<SliceReader<'_>> as *const ());
}
