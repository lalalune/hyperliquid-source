//! RE-005 #3912. Static MessagePack probe. U256 adapted from the MIT action serializer.
#![allow(dead_code)]
// StateA is a second tagged payload with a different final key.
use rmp_serde::{encode::Error, Serializer};
use serde::Serialize;
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
enum GovCategory {
    Accelerated,
    Constitutional,
    Ecosystem,
    Electoral,
}
extern crate hex;
use hex::serialize_uint;
use serde::Serializer as Ser;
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

#[derive(Serialize)]
struct Chain(ChainKind);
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
struct Text(String);
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct GovProposeAction {
    signature_chain_id: U256,
    hyperliquid_chain: Chain,
    title: Text,
    description: Text,
    category: GovCategory,
    nonce: u64,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct StateA {
    signature_chain_id: U256,
    hyperliquid_chain: Chain,
    title: Text,
    description: Text,
    category: GovCategory,
    #[cfg_attr(single, serde(rename = "nonce"))]
    time: u64,
}
#[derive(Serialize)]
#[serde(tag = "type", rename_all = "camelCase")]
enum Action {
    GovPropose(GovProposeAction),
    Other(StateA),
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
    #[cfg(not(explicit))]
    black_box(owned::<Action> as fn(&_) -> _);

    #[cfg(explicit)]
    {
        black_box(owned::<StateA> as fn(&_) -> _);
        black_box(GovProposeAction::encode as fn(&_, explicit::Tagged) -> _);
        black_box(explicit::tagged as fn(&_, &mut _) -> _);
        black_box(explicit::serialize_field as fn(_, _, _) -> _);
    }
    black_box(Vec::<u64>::reserve as fn(&mut Vec<u64>, usize));
}

#[cfg(explicit)]
mod explicit {
    use super::*;
    type Owned =
        Serializer<Vec<u8>, rmp_serde::config::StructMapConfig<rmp_serde::config::DefaultConfig>>;
    pub(super) struct Tagged<'a> {
        ty: &'static str,
        variant: &'static str,
        key: &'static str,
        value: &'static str,
        delegate: &'a mut Owned,
    }
    impl GovProposeAction {
        #[inline(never)]
        pub(super) fn encode(&self, t: Tagged) -> Result<(), Error> {
            use serde::ser::SerializeStruct;
            let mut m = t.delegate.serialize_struct("GovProposeAction", 7)?;
            m.serialize_field(t.key, t.value)?;
            m.serialize_field("signatureChainId", &self.signature_chain_id)?;
            m.serialize_field("hyperliquidChain", &self.hyperliquid_chain)?;
            m.serialize_field("title", &self.title)?;
            m.serialize_field("description", &self.description)?;
            m.serialize_field("category", &self.category)?;
            serialize_field(m, "nonce", self.nonce)?;
            Ok(())
        }
    }
    #[inline(never)]
    pub(super) fn tagged(a: &GovProposeAction, w: &mut Owned) -> Result<(), Error> {
        a.encode(Tagged {
            ty: "Action",
            variant: "GovPropose",
            key: "type",
            value: "govPropose",
            delegate: w,
        })
    }

    type Fields<'a> = rmp_serde::encode::Compound<
        'a,
        Vec<u8>,
        rmp_serde::config::StructMapConfig<rmp_serde::config::DefaultConfig>,
    >;
    #[inline(never)]
    pub(super) fn serialize_field(
        mut m: Fields,
        key: &'static str,
        value: u64,
    ) -> Result<(), Error> {
        use serde::ser::SerializeStruct;
        m.serialize_field(key, &value)?;
        m.end()
    }
}
