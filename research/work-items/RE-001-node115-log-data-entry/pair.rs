use serde::{ser::SerializeMap, Serialize, Serializer};
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[inline(never)]
fn format_prefixed(b: &[u8]) -> String {
    bytefmt::format_prefixed(b)
}
struct Bytes(alloy_primitives::Bytes);
impl Serialize for Bytes {
    fn serialize<T: Serializer>(&self, s: T) -> Result<T::Ok, T::Error> {
        if s.is_human_readable() {
            s.serialize_str(&format_prefixed(self.0.as_ref()))
        } else {
            s.serialize_bytes(self.0.as_ref())
        }
    }
}
type F = rmp_serde::Serializer<&'static mut rmp_serde::encode::FallibleWriter>;
type M = <&'static mut F as Serializer>::SerializeMap;
type O = rmp_serde::Serializer<Vec<u8>>;
fn main() {
    black_box(Bytes::serialize::<&mut O> as *const ());

    black_box(M::serialize_entry::<str, Bytes> as *const ());
    black_box(Vec::<u8>::reserve as *const ());
}
