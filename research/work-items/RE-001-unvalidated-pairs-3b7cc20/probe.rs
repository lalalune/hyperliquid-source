// MIT. Compile-only Serde Content sequence probes.
#![allow(dead_code)]
use serde::{
    __private229::de::{Content, ContentDeserializer},
    Deserialize,
};
use serde_json::Error;
#[path = "../RE-001-node115-l1map-sampler/jem.rs"]
mod jem;
#[derive(Deserialize)]
pub struct Unvalidated<T>(T);
#[derive(Deserialize)]
pub struct Bytes([u8; 20]);
#[derive(Deserialize)]
pub struct Address(Bytes);
#[derive(Deserialize)]
pub struct Key(String);
#[derive(Deserialize)]
pub enum Flag {
    A,
    B,
    C,
}
macro_rules! probe {
    ($($id:ident $ty:ty;)*) => {$(
       #[inline(never)]
       #[no_mangle]
       pub fn $id(data:Content<'_>)->Result<Vec<$ty>,Error>{
         Vec::deserialize(ContentDeserializer::new(data))
       }
    )*}
}
probe! {
  first (TextKey,Value);
  second (FixedKey,Value);
  third (Key,Flag);
  fourth (Unvalidated<Key>,Flag);
  fifth (String,Flag);
}

#[cfg(not(bare))]
type TextKey = Unvalidated<Key>;
#[cfg(not(bare))]
type FixedKey = Unvalidated<Address>;
#[cfg(bare)]
type TextKey = String;
#[cfg(bare)]
type FixedKey = Address;

#[cfg(not(plain))]
type Value = Unvalidated<u64>;
#[cfg(plain)]
type Value = u64;
fn main() {
    std::hint::black_box((
        first as *const (),
        second as *const (),
        third as *const (),
        fourth as *const (),
        fifth as *const (),
    ));
}
