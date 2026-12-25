//! MessagePack readers of a 32-byte hash newtype: alloy-primitives `FixedBytes<32>` over the extension reader of rmp-serde.
#![allow(unexpected_cfgs, dead_code)]
use alloy_primitives::{Address, FixedBytes};
use serde::Deserialize;
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Deserialize)]
pub struct EvmTxHash(pub FixedBytes<32>);
#[derive(Deserialize)]
pub struct Broadcaster(pub Address);
#[derive(Deserialize)]
pub enum DelayedActionBroadcaster {
    Evm(EvmTxHash),
    Broadcaster(Broadcaster),
}
/// Reads the enum from a borrowed-slice deserializer.
#[inline(never)]
pub fn decode(bytes: &[u8]) -> Result<DelayedActionBroadcaster, rmp_serde::decode::Error> {
    DelayedActionBroadcaster::deserialize(&mut rmp_serde::Deserializer::from_read_ref(bytes))
}

#[inline(never)]
fn pack<'a, T: Deserialize<'a>>(bytes: &'a [u8]) -> bool { rmp_serde::from_slice::<T>(bytes).is_ok() }
#[cfg(more)]
#[inline(never)]
fn pack_read<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> bool { rmp_serde::from_read::<_, T>(bytes).is_ok() }

/// Build device: more users of the error drop in the unit of `FixedVisitor`.
#[derive(Deserialize)]
#[serde(untagged)]
pub enum Either { Hash(FixedBytes<32>), Address(Address) }
#[cfg(more)]
#[derive(Deserialize)]
pub struct Table { pub key: FixedBytes<32>, pub rows: Vec<(Address, FixedBytes<32>)> }

/// Build device: the unit of `FixedBytes` takes the address of the `io::Error` drop, so LLVM keeps its pointer argument.
pub trait KeepIoDrop { fn keep(); }
impl KeepIoDrop for FixedBytes<32> {
    #[inline(never)]
    fn keep() { black_box(std::ptr::drop_in_place::<std::io::Error> as *const ()); }
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let v: Vec<u8> = a.iter().map(|a| a.len() as u8).collect();
    black_box(decode(&v).is_ok());
    <FixedBytes<32> as KeepIoDrop>::keep();
    black_box(pack::<Either>(&v));
    #[cfg(more)]
    {
        black_box(pack::<FixedBytes<8>>(&v));
        black_box(pack::<FixedBytes<256>>(&v));
        black_box(pack::<alloy_primitives::Signature>(&v));
        black_box(pack::<Option<EvmTxHash>>(&v));
        black_box(pack::<Table>(&v));
        black_box(pack_read::<FixedBytes<32>>(&v));
    }
}
