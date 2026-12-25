//! A map from a hash to nothing, beside two maps whose pair writers share its helpers.
use map_rows::*;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
macro_rules! flat { ($($t:ty;)*) => { $(
    write(&std::hint::black_box(Flat::<$t> { a: Default::default(), b: Default::default(), inner: Inner { x: 1, y: 2 } }));
)* } }
fn main() { flat! { RingMap<B20, ()>; RingMap<User, ()>; RingMap<Text, ()>; } }
