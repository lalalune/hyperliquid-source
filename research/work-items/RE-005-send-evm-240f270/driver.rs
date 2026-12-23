//! RE-005 #3912. Static MessagePack probe. U256 adapted from the MIT action serializer.
#![allow(dead_code)]
use rmp_serde::{encode::Error, Serializer};
use serde::Serialize;
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
extern crate hex;
use hex::serialize_uint;
use serde::Serializer as Ser;
/// 256-bit integer as little-endian 64-bit limbs, written as minimal hexadecimal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct U256(pub [u64; 4]);

impl Serialize for U256 {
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
enum AddressEncoding {
    Hex,
    Base58,
}
#[derive(Serialize)]
struct Unvalidated<T>(T);
#[derive(Serialize)]
struct Units(u64);
#[derive(Serialize)]
struct ChainId(u32);
#[inline(never)]
fn prefixed(bytes: &[u8]) -> String {
    let mut text = vec![0; 2 * bytes.len() + 2];
    hex::to_hex_raw(&mut text, bytes, false).to_owned()
}
// Layout probe only. Words 1 and 2 carry the slice. No claim about the shared word.
struct EvmBytes {
    bytes: Vec<u8>,
    shared: usize,
}
impl Serialize for EvmBytes {
    #[inline(always)]
    fn serialize<S: Ser>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            serializer.serialize_str(&prefixed(&self.bytes))
        } else {
            serializer.serialize_bytes(&self.bytes)
        }
    }
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SendToEvmWithDataAction {
    signature_chain_id: U256,
    hyperliquid_chain: Chain,
    token: Text,
    amount: Text,
    source_dex: Text,
    destination_recipient: Text,
    address_encoding: AddressEncoding,
    destination_chain_id: ChainId,
    gas_limit: Units,
    data: Unvalidated<EvmBytes>,
    nonce: u64,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
// Synthetic second serializer root to share the string and integer methods.
struct Other {
    memo0: Text,
    memo1: Text,
    memo2: Text,
    memo3: Text,
    memo4: Text,
    memo5: Text,
    #[cfg(not(short))]
    memo6: Text,
    #[cfg(not(short))]
    memo7: Text,
    #[cfg(not(short))]
    memo8: Text,
    #[cfg(not(short))]
    memo9: Text,
    time: u64,
}
#[derive(Serialize)]
#[serde(tag = "type", rename_all = "camelCase")]
enum Action {
    SendToEvmWithData(SendToEvmWithDataAction),
    Other(Other),
}
type Owned =
    Serializer<Vec<u8>, rmp_serde::config::StructMapConfig<rmp_serde::config::DefaultConfig>>;
fn owned<T: Serialize>(a: &T) -> Result<Vec<u8>, Error> {
    let mut w = Serializer::new(Vec::new()).with_struct_map();
    a.serialize(&mut w)?;
    Ok(w.into_inner())
}
fn named<T: Serialize>(a: &T) -> Result<Vec<u8>, Error> {
    rmp_serde::to_vec_named(a)
}
fn main() {
    black_box(named::<Action> as fn(&_) -> _);
    black_box(hex::to_hex_raw as for<'a, 'b> fn(&'a mut [u8], &'b [u8], bool) -> &'a str);
    {
        black_box(owned::<Other> as fn(&_) -> _);
        black_box(SendToEvmWithDataAction::encode as fn(&_, explicit::Tagged) -> _);
        black_box(explicit::tagged as fn(&_, &mut _) -> _);
    }
    black_box(Vec::<u64>::reserve as fn(&mut Vec<u64>, usize));
    black_box(<&mut Owned as Ser>::serialize_newtype_struct::<EvmBytes> as fn(_, _, _) -> _);
}
mod explicit {
    use super::*;
    pub(super) struct Tagged<'a> {
        ty: &'static str,
        variant: &'static str,
        key: &'static str,
        value: &'static str,
        delegate: &'a mut Owned,
    }
    impl SendToEvmWithDataAction {
        #[inline(never)]
        pub(super) fn encode(&self, t: Tagged) -> Result<(), Error> {
            use serde::ser::SerializeStruct;
            let mut m = t.delegate.serialize_struct("SendToEvmWithDataAction", 12)?;
            m.serialize_field(t.key, t.value)?;
            m.serialize_field("signatureChainId", &self.signature_chain_id)?;
            m.serialize_field("hyperliquidChain", &self.hyperliquid_chain)?;
            m.serialize_field("token", &self.token)?;
            m.serialize_field("amount", &self.amount)?;
            m.serialize_field("sourceDex", &self.source_dex)?;
            m.serialize_field("destinationRecipient", &self.destination_recipient)?;
            m.serialize_field("addressEncoding", &self.address_encoding)?;
            m.serialize_field("destinationChainId", &self.destination_chain_id)?;
            m.serialize_field("gasLimit", &self.gas_limit)?;
            m.serialize_field("data", &self.data)?;
            m.serialize_field("nonce", &self.nonce)?;
            m.end()?;
            Ok(())
        }
    }
    #[inline(never)]
    pub(super) fn tagged(a: &SendToEvmWithDataAction, w: &mut Owned) -> Result<(), Error> {
        a.encode(Tagged {
            ty: "Action",
            variant: "SendToEvmWithData",
            key: "type",
            value: "sendToEvmWithData",
            delegate: w,
        })
    }
}
