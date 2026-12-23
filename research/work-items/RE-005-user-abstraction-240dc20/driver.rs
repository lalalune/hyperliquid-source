//! RE-005 #3912. Static MessagePack probe. H160 and U256 adapted from the MIT action serializer.
#![allow(dead_code)]
// StateA is a second field caller with a different key.
use rmp_serde::{encode::Error, Serializer};
use serde::Serialize;
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[derive(Serialize)]
#[serde(rename_all = "lowercase")]
enum Abstraction {
    E,
    I,
    Z,
    U,
    P,
}
extern crate hex;
use hex::{serialize_raw, serialize_uint};
use serde::Serializer as Ser;
macro_rules! fixed {
    ($($name:ident $size:literal),*) => {$(
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
        pub struct $name(pub [u8; $size]);

        impl Serialize for $name {
            fn serialize<S: Ser>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                let mut text = [0; 2 + 2 * $size];
                serialize_raw(&mut text, &self.0, serializer)
            }
        }
    )*};
}
fixed!(H160 20);

/// 256-bit integer as little-endian 64-bit limbs, written as minimal hexadecimal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct U256(pub [u64; 4]);

impl Serialize for U256 {
    #[cfg_attr(borrowed, inline(never))]
    fn serialize<S: Ser>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut text = [0; 2 + 2 * 32];
        let mut bytes = [0; 32];
        for limb in 0..4 {
            bytes[8 * limb..8 * limb + 8].copy_from_slice(&self.0[3 - limb].to_be_bytes());
        }
        serialize_uint(&mut text, &bytes, serializer)
    }
}

#[cfg(not(flat))]
#[derive(Serialize)]
struct Chain(ChainKind);
#[cfg(flat)]
type Chain = ChainKind;
enum ChainKind {
    Local,
    Sandbox,
    Testnet,
    Mainnet,
}
impl Serialize for ChainKind {
    fn serialize<S: Ser>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Local => s.serialize_unit_variant("Chain", 0, "Local"),
            Self::Sandbox => s.serialize_unit_variant("Chain", 1, "Sandbox"),
            Self::Testnet => s.serialize_unit_variant("Chain", 2, "Testnet"),
            Self::Mainnet => s.serialize_unit_variant("Chain", 3, "Mainnet"),
        }
    }
}
#[derive(Serialize)]
#[serde(transparent)]
struct Address(H160);
#[derive(Serialize)]
struct Nonce(u64);
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct UserSetAbstractionAction {
    signature_chain_id: U256,
    hyperliquid_chain: Chain,
    user: Address,
    abstraction: Abstraction,
    nonce: Nonce,
}
#[derive(Serialize)]
struct StateA {
    r: u64,
    a: Abstraction,
    s: Vec<u64>,
}
#[derive(Serialize)]
#[serde(tag = "type", rename_all = "camelCase")]
enum Action {
    UserSetAbstraction(UserSetAbstractionAction),
    Other(UserSetAbstractionAction),
}
fn named<T: Serialize>(a: &T) -> Result<Vec<u8>, Error> {
    rmp_serde::to_vec_named(a)
}
fn owned<T: Serialize>(a: &T) -> Result<Vec<u8>, Error> {
    let mut w = Serializer::new(Vec::new()).with_struct_map();
    a.serialize(&mut w)?;
    Ok(w.into_inner())
}
fn main() {
    black_box(hex::to_hex_raw as for<'a, 'b> fn(&'a mut [u8], &'b [u8], bool) -> &'a str);
    black_box(named::<Action> as fn(&_) -> _);
    black_box(owned::<Action> as fn(&_) -> _);
    black_box(named::<StateA> as fn(&_) -> _);
    black_box(owned::<StateA> as fn(&_) -> _);
    black_box(Vec::<u64>::reserve as fn(&mut Vec<u64>, usize));
}
