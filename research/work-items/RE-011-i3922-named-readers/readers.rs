//! RE-011 #3922. Named arguments inferred from node #115.
//! Read<T, VA> identifies an out-of-line decoder by output layout and call edge.
use serde::de::{Deserializer, Error, Visitor};
use std::fmt;
use std::{hint::black_box, marker::PhantomData};
pub struct Read<T, const VA: u32>(T);
struct Field<T, const VA: u32>(PhantomData<T>);
#[inline(never)]
fn decode<T: Default, const VA: u32>(x: u64) -> Result<T, u8> {
    black_box((VA, x));
    black_box(Ok(T::default()))
}
impl<T: Default, const VA: u32> Visitor<'_> for Field<T, VA> {
    type Value = Read<T, VA>;
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("RPC value")
    }
    fn visit_u64<E: Error>(self, x: u64) -> Result<Self::Value, E> {
        decode::<T, VA>(x).map(Read).map_err(E::custom)
    }
    fn visit_str<E: Error>(self, x: &str) -> Result<Self::Value, E> {
        self.visit_u64(x.len() as u64)
    }
}
impl<'de, T: Default, const VA: u32> Deserialize<'de> for Read<T, VA> {
    #[inline]
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(Field(PhantomData))
    }
}
impl Default for Height {
    fn default() -> Self {
        Self::Latest
    }
}
impl Default for BlockId {
    fn default() -> Self {
        Self::Number(Height::Latest)
    }
}
use serde::Deserialize;

pub enum Height {
    Latest,
    Finalized,
    Safe,
    Earliest,
    Pending,
    Number(u64),
}
pub enum BlockId {
    Hash([u8; 32], Option<bool>),
    Number(Height),
}
type Number = Read<Height, 0x26e9e00>;
type Address = Read<[u8; 20], 0x298d2f0>;
type OptionalBlock = Option<Read<BlockId, 0x26e32c0>>;

macro_rules! arguments {
    ($($name:ident { $($fields:tt)* })*) => {
        $(pub mod $name {
            use super::*;
            #[derive(Deserialize)]
            pub struct ParamsObject { $($fields)* }
        })*
        crate::capture::readers! { $($name::ParamsObject;)* }
    }
}
arguments! {
    at_1e94260 { number: Number }
    at_1f92200 { number: Number }
    at_1ebbd40 { number: Number, index: Read<u64,0x26e6440> }
    at_1f8bba0 { number: Number, full: bool }
    at_1f2ab10 { address: Address }
    at_1e64540 { #[serde(alias="blockId")] block_id: Read<BlockId,0x26e32c0> }
    at_1f5cc20 { address: Address, #[serde(alias="blockId")] block_id: OptionalBlock }
    at_1f87830 { address: Address, #[serde(alias="blockId")] block_id: OptionalBlock }
    at_1f970a0 { address: Address, #[serde(alias="blockId")] block_id: OptionalBlock }
    at_1f4f020 { address: Address, index: Read<[u64;4],0x2666d20>, #[serde(alias="blockId")] block_id: OptionalBlock }
}
