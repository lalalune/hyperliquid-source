use serde::{Serialize, Serializer};
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[derive(Serialize)]
struct Address([u8; 20]);
struct Opaque([u64; 5]);
impl Serialize for Opaque {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(s)
    }
}
#[derive(Serialize)]
struct Nested {
    user: Option<Address>,
    res: Opaque,
}
type Owned = rmp_serde::Serializer<Vec<u8>>;
type Sink = &'static mut rmp_serde::encode::FallibleWriter;
type Direct = rmp_serde::Serializer<Sink>;
fn main() {
    black_box(Nested::serialize::<&mut Owned> as *const ());
    black_box(Nested::serialize::<&mut Direct> as *const ());
    black_box(Vec::<u8>::reserve as *const ());
    black_box(rmp::encode::write_array_len::<Sink> as *const ());
    black_box(rmp::encode::write_map_len::<Sink> as *const ());
    black_box(rmp::encode::write_str::<Sink> as *const ());
}
