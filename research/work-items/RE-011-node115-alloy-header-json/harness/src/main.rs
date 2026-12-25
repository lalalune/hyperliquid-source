//! Writers of block headers and of the values around them as JSON into a `Vec<u8>`. The program is compiled, never run.
//! The `#[cfg(NAME)]` parts are further users of the same field writers; which of them exist decides what stays a function of its own.
#![allow(unexpected_cfgs, dead_code)]
use alloy_consensus::Header;
use alloy_primitives::{Address, Bloom, Bytes, B256, B64, U256};
use serde::Serialize;
use serde_json::{ser::{CompactFormatter, PrettyFormatter}, Error, Serializer};
use std::hint::black_box;

macro_rules! w1 { ($x:ident) => { black_box($x); black_box($x); black_box($x); black_box($x); black_box($x); black_box($x); black_box($x); black_box($x); } }
macro_rules! w2 { ($x:ident) => { w1!($x); w1!($x); w1!($x); w1!($x); w1!($x); w1!($x); w1!($x); w1!($x); } }
macro_rules! w3 { ($x:ident) => { w2!($x); w2!($x); w2!($x); w2!($x); w2!($x); w2!($x); w2!($x); w2!($x); } }
/// Weight: plain statements in a method of a foreign type, so that the unit of that type's module stays apart.
trait Weight { fn weigh(x: u64); }
macro_rules! weigh { ($t:ty) => { impl Weight for $t { #[inline(never)] fn weigh(x: u64) { w3!(x); w3!(x); w3!(x); w3!(x); } } } }
#[cfg(w_head)] weigh!(Header);
#[cfg(w_json)] weigh!(Serializer<Vec<u8>>);
#[cfg(w_fmt)] weigh!(PrettyFormatter<'static>);
#[cfg(w_hash)] weigh!(B256);
#[cfg(w_bytes)] weigh!(Bytes);
#[cfg(w_root)] weigh!(Sealed);

#[inline(never)]
fn pretty<T: Serialize>(x: &T) -> Result<Vec<u8>, Error> { let mut v = Vec::with_capacity(128); x.serialize(&mut Serializer::with_formatter(&mut v, PrettyFormatter::new()))?; Ok(v) }
#[inline(never)]
fn compact<T: Serialize>(x: &T) -> Result<Vec<u8>, Error> { let mut v = Vec::with_capacity(128); x.serialize(&mut Serializer::with_formatter(&mut v, CompactFormatter))?; Ok(v) }

/// A header and its hash.
#[derive(Serialize)] pub struct Sealed { pub hash: B256, pub header: Header }
#[derive(Serialize)] pub struct Block { pub header: Sealed, pub ommers: Vec<Header>, pub size: Option<U256> }
/// Values of a header under other keys.
#[derive(Serialize)] pub struct Hashes { pub a: B256, pub b: B256, #[serde(skip_serializing_if = "Option::is_none")] pub c: Option<B256>, pub d: Option<B256> }
#[derive(Serialize)] pub struct Data { pub input: Bytes, pub data: Bytes, pub other: Bytes }
#[derive(Serialize)] pub struct DataLate { pub a: u64, pub b: u64, #[serde(skip_serializing_if = "Option::is_none")] pub c: Option<u64>, pub input: Bytes, #[serde(rename = "extraData")] pub extra: Bytes }
#[derive(Serialize)] pub struct Numbers { #[serde(with = "quantity")] pub a: u64, #[serde(with = "quantity")] pub b: u64, pub u: U256, pub v: U256 }
#[derive(Serialize)] pub struct Rest { pub address: Address, pub bloom: Bloom, pub bloom2: Bloom, pub nonce: B64, pub nonce2: B64, pub to: Address }
#[derive(Serialize)] pub struct Small { pub a: u64, pub b: bool }
#[derive(Serialize)] pub struct Small2 { pub a: String, pub b: u32 }
#[derive(Serialize)] pub struct Small3 { pub a: Option<u64>, pub b: Vec<u8> }
/// Numbers written as entries of a map, not as fields.
pub struct Map(pub U256, pub U256, pub B256);
impl Serialize for Map { fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
    use serde::ser::SerializeMap; let mut m = s.serialize_map(Some(3))?; m.serialize_entry("first", &self.0)?; m.serialize_entry("second", &self.1)?; m.serialize_entry("third", &self.2)?; m.end()
} }
/// Records with several 256-bit numbers.
#[derive(Serialize)] pub struct Wide { pub value: U256, pub gas: U256, pub price: U256, pub hash: B256 }
#[derive(Serialize)] pub struct Wide2 { #[serde(skip_serializing_if = "Option::is_none")] pub to: Option<Address>, pub r: U256, pub s: U256, #[serde(rename = "chainId")] pub chain: U256 }
#[derive(Serialize)] pub struct Wide3 { pub hash: B256, #[serde(rename = "totalDifficulty")] pub total: U256, pub size: Option<U256>, pub balance: U256 }
mod quantity { use super::*; pub fn serialize<S: serde::Serializer>(x: &u64, s: S) -> Result<S::Ok, S::Error> { s.collect_str(&format_args!("0x{x:x}")) } }

macro_rules! users { ($($n:ident $f:ident $t:ty;)*) => { fn main() {
    $( #[cfg($n)] black_box($f::<$t> as fn(&$t) -> _); )*
    #[cfg(w_head)] Header::weigh(black_box(1));
    #[cfg(w_json)] <Serializer<Vec<u8>>>::weigh(black_box(1));
    #[cfg(w_fmt)] <PrettyFormatter<'static>>::weigh(black_box(1));
    #[cfg(w_hash)] <B256 as Weight>::weigh(black_box(1));
    #[cfg(w_bytes)] <Bytes as Weight>::weigh(black_box(1));
    #[cfg(w_root)] Sealed::weigh(black_box(1));
} } }
users! {
    p_map pretty Map; p_wide pretty Wide; p_wide2 pretty Wide2; p_wide3 pretty Wide3; p_sig pretty alloy_primitives::Signature; p_auth pretty alloy_eips::eip7702::SignedAuthorization;
    p_sealed pretty Sealed; p_head pretty Header; p_heads pretty Vec<Header>; p_block pretty Block; p_hashes pretty Hashes; p_data pretty Data; p_late pretty DataLate;
    p_numbers pretty Numbers; p_rest pretty Rest; p_small pretty Small; p_small2 pretty Small2; p_small3 pretty Small3; p_wd pretty alloy_eips::eip4895::Withdrawal;
    p_log pretty alloy_primitives::Log; p_acc pretty alloy_eips::eip2930::AccessList; p_legacy pretty alloy_consensus::TxLegacy; p_tx pretty alloy_consensus::TxEip1559;
    p_tx2 pretty alloy_consensus::TxEip2930; p_tx4 pretty alloy_consensus::TxEip7702;
    c_block compact Block; c_head compact Header; c_data compact Data; c_hashes compact Hashes; c_rest compact Rest; c_tx compact alloy_consensus::TxEip1559;
}
