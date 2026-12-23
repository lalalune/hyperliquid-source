use serde::{Serialize, Serializer};
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[derive(Serialize)]
struct Address([u8; 20]);
struct Id([u8; 32]);
impl Serialize for Id {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(&self.0)
    }
}
#[derive(Serialize)]
enum Broadcaster {
    Evm(Id),
    Broadcaster(Address),
}
type Owned = rmp_serde::Serializer<Vec<u8>>;
fn main() {
    black_box(Broadcaster::serialize::<&mut Owned> as *const ());
    black_box(Vec::<u8>::reserve as *const ());
}
