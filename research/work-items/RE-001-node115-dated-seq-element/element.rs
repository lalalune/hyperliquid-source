use serde::{ser::SerializeTuple, Serialize, Serializer};
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[derive(Serialize)]
pub struct Time(pub u32, pub u32, pub u32);
type Owned = rmp_serde::Serializer<Vec<u8>>;
type Pair = (Time, Signed);
#[repr(transparent)]
pub struct Signed([u128; 21]);
#[derive(Serialize)]
pub struct Wire {
    signature: [u64; 9],
    transaction: [u128; 14],
}
const _: () = {
    assert!(std::mem::offset_of!(Wire, signature) == 224);
    assert!(std::mem::size_of::<Wire>() == 304);
    assert!(std::mem::size_of::<Pair>() == 352);
    assert!(std::mem::offset_of!(Pair, 1) == 16);
};
extern "Rust" {
    fn clone_signed(input: &Signed) -> Signed;
    fn signed(input: Signed) -> Wire;
    fn drop_wire(input: &mut Wire);
}
impl Clone for Signed {
    #[inline(never)]
    fn clone(&self) -> Self {
        unsafe { clone_signed(self) }
    }
}
impl Drop for Wire {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { drop_wire(self) }
    }
}
impl Serialize for Signed {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        unsafe { signed(self.clone()) }.serialize(s)
    }
}
type Sink = &'static mut rmp_serde::encode::FallibleWriter;
type S = rmp_serde::Serializer<Sink>;
fn main() {
    black_box(Wire::serialize::<&mut Owned> as *const ());
    black_box(Vec::<u8>::reserve as *const ());
    black_box(<[Pair]>::serialize::<&mut Owned> as *const ());
    black_box(<<&mut Owned as Serializer>::SerializeTuple as SerializeTuple>::end as *const ());
    black_box(<(Time, u64)>::serialize::<&mut Owned> as *const ());
    black_box(<(u64, Time)>::serialize::<&mut Owned> as *const ());
    black_box(<(String, Time)>::serialize::<&mut Owned> as *const ());
    black_box(rmp::encode::write_array_len::<Vec<u8>> as *const ());
    black_box(rmp::encode::write_uint::<Vec<u8>> as *const ());
    black_box(rmp::encode::write_str::<Vec<u8>> as *const ());
    black_box(Wire::serialize::<&mut S> as *const ());
    black_box(Vec::<u8>::reserve as *const ());
    black_box(<[Pair]>::serialize::<&mut S> as *const ());
    black_box(<<&mut S as Serializer>::SerializeTuple as SerializeTuple>::end as *const ());
    black_box(<(Time, u64)>::serialize::<&mut S> as *const ());
    black_box(<(u64, Time)>::serialize::<&mut S> as *const ());
    black_box(<(String, Time)>::serialize::<&mut S> as *const ());
    black_box(rmp::encode::write_array_len::<Sink> as *const ());
    black_box(rmp::encode::write_uint::<Sink> as *const ());
    black_box(rmp::encode::write_str::<Sink> as *const ());
    black_box(Vec::<u64>::try_reserve as *const ());
    black_box(Vec::<u16>::try_reserve as *const ());
}
