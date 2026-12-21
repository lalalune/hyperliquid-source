//! MIT. Compact archive record projection. Its caller supplies the block hash.
//! The 23 header fields and quantity displays adapt RE-011-evm-archive-header-5ae03e0.
//! No transaction, receipt or precompile payload is executed.
#![allow(dead_code)]
use bytes::Bytes;
use once_cell::sync::OnceCell;
use serde::{ser::SerializeStruct, Serialize, Serializer};
use std::collections::{BTreeMap, VecDeque};

#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Hex<const N: usize>([u8; N]);
impl<const N: usize> Serialize for Hex<N> {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut buf = const_hex::Buffer::<N, true>::new();
        s.serialize_str(buf.format(&self.0))
    }
}
pub type Hash = Hex<32>;
type Addr = Hex<20>;
#[repr(transparent)]
struct Blob(Bytes);
impl Serialize for Blob {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&const_hex::encode_prefixed(self.0.as_ref()))
    }
}

#[repr(transparent)]
struct Height(u64);
impl Serialize for Height {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_u64(self.0)
    }
    #[cfg(projected)]
    #[inline(always)]
    fn append_value<M: serde::ser::SerializeMap + ?Sized>(
        &self,
        map: &mut M,
    ) -> Result<(), M::Error> {
        let n = self.0;
        map.serialize_value(&n)
    }
}

#[repr(C)]
pub struct Lookup {
    block_number: Height,
    index: Height,
}
impl Serialize for Lookup {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut q = s.serialize_struct("Lookup", 2)?;
        q.serialize_field("blockNumber", &self.block_number)?;
        q.serialize_field("index", &self.index)?;
        q.end()
    }
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Withdrawal {
    index: u64,
    validator_index: u64,
    address: Addr,
    amount: u64,
}

#[repr(C)]
struct Block<T> {
    header: Header,
    hash: OnceCell<Hash>,
    transactions: Vec<T>,
    ommers: Vec<Header>,
    withdrawals: Option<Vec<Withdrawal>>,
}
#[derive(Serialize)]
struct Sealed<'a> {
    hash: &'a Hash,
    header: &'a Header,
}
#[derive(Serialize)]
struct Body<'a, T> {
    transactions: &'a [T],
    ommers: &'a [Header],
    withdrawals: &'a Option<Vec<Withdrawal>>,
}
#[derive(Serialize)]
struct Wire<'a, T> {
    header: Sealed<'a>,
    body: Body<'a, T>,
}
impl<T: Serialize> Serialize for Block<T> {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let hash = self
            .hash
            .get()
            .ok_or_else(|| serde::ser::Error::custom("missing supplied block hash"))?;
        let wire = Wire {
            header: Sealed {
                hash,
                header: &self.header,
            },
            body: Body {
                transactions: &self.transactions,
                ommers: &self.ommers,
                withdrawals: &self.withdrawals,
            },
        };
        s.serialize_newtype_variant("EvmBlock", 0, "Reth115", &wire)
    }
}
#[derive(Serialize)]
enum Type {
    Legacy,
    Eip2930,
    Eip1559,
    Eip4844,
    Eip7702,
}
#[derive(Serialize)]
struct Log {
    address: Addr,
    topics: Vec<Hash>,
    data: Blob,
}
#[derive(Serialize)]
struct Receipt {
    tx_type: Type,
    success: bool,
    cumulative_gas_used: Height,
    logs: Vec<Log>,
}
#[derive(Serialize)]
struct System<T> {
    tx: T,
    receipt: Option<Receipt>,
    from: Option<Addr>,
}
#[derive(Serialize)]
struct Input {
    input: Blob,
    gas_limit: Height,
}
#[derive(Serialize)]
enum Output {
    Ok { gas_used: Height, bytes: Blob },
    OutOfGas,
    Error,
    UnexpectedError,
}

type Calls = Vec<(Input, Output)>;
enum Responses {
    Small(VecDeque<(Addr, Calls)>),
    Large(BTreeMap<Addr, Calls>),
}
impl Serialize for Responses {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Small(items) => s.collect_seq(items),
            Self::Large(items) => s.collect_seq(items),
        }
    }
}

#[repr(transparent)]
struct List<T>(Vec<T>);
impl<T: Serialize> Serialize for List<T> {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.0.as_slice())
    }
    #[cfg(projected)]
    #[inline(always)]
    fn append_value<M: serde::ser::SerializeMap + ?Sized>(
        &self,
        map: &mut M,
    ) -> Result<(), M::Error> {
        map.serialize_value(self.0.as_slice())
    }
}
#[repr(C)]
pub struct Archive<T> {
    block: Block<T>,
    receipts: List<Receipt>,
    system_txs: List<System<T>>,
    read_precompile_calls: Responses,
    highest_precompile_address: Option<Addr>,
}
impl<T: Serialize> Serialize for Archive<T> {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        #[cfg(not(projected))]
        let mut value = s.serialize_struct("BlockAndReceipts", 5)?;
        #[cfg(not(projected))]
        {
            fields(&mut value, self)?;
            value.end()
        }
        #[cfg(projected)]
        s.write_archive(|out| fields(out, self))
    }
}
#[inline(always)]
fn fields<T: Serialize, M: SerializeStruct>(
    out: &mut M,
    item: &Archive<T>,
) -> Result<(), M::Error> {
    out.serialize_field("block", &item.block)?;
    out.serialize_field("receipts", &item.receipts)?;
    out.serialize_field("system_txs", &item.system_txs)?;
    out.serialize_field("read_precompile_calls", &item.read_precompile_calls)?;
    out.serialize_field(
        "highest_precompile_address",
        &item.highest_precompile_address,
    )?;
    Ok(())
}
pub type Row = Archive<serde_json::Value>;
const _: () = assert!(std::mem::size_of::<Header>() == 768);
const _: () = assert!(std::mem::size_of::<Block<serde_json::Value>>() == 888);
const _: () = assert!(std::mem::offset_of!(Row, highest_precompile_address) == 0x3c8);

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Header {
    parent_hash: Hex<32>,
    #[serde(rename = "sha3Uncles")]
    ommers_hash: Hex<32>,
    #[serde(rename = "miner")]
    beneficiary: Addr,
    state_root: Hex<32>,
    transactions_root: Hex<32>,
    receipts_root: Hex<32>,
    logs_bloom: Hex<256>,
    difficulty: U256,
    #[serde(with = "quantity")]
    number: u64,
    #[serde(with = "quantity")]
    gas_limit: u64,
    #[serde(with = "quantity")]
    gas_used: u64,
    #[serde(with = "quantity")]
    timestamp: u64,
    extra_data: Blob,
    mix_hash: Hex<32>,
    nonce: Hex<8>,
    #[serde(skip_serializing_if = "Option::is_none", with = "optional")]
    base_fee_per_gas: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    withdrawals_root: Option<Hex<32>>,
    #[serde(skip_serializing_if = "Option::is_none", with = "optional")]
    blob_gas_used: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none", with = "optional")]
    excess_blob_gas: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    parent_beacon_block_root: Option<Hex<32>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    requests_hash: Option<Hex<32>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    block_access_list_hash: Option<Hex<32>>,
    #[serde(skip_serializing_if = "Option::is_none", with = "optional")]
    slot_number: Option<u64>,
}

mod quantity {
    #[inline(never)]
    pub fn serialize<S: serde::Serializer>(v: &u64, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(&format_args!("0x{:x}", v))
    }
}
mod optional {
    #[inline(never)]
    pub fn serialize<S: serde::Serializer>(v: &Option<u64>, s: S) -> Result<S::Ok, S::Error> {
        if let Some(value) = v {
            super::quantity::serialize(value, s)
        } else {
            s.serialize_none()
        }
    }
}
// The harness stores least-significant limbs first. Use minimal quantity notation.
pub struct U256(pub [u64; 4]);
impl serde::Serialize for U256 {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use std::fmt::Write;
        let top = self.0.iter().rposition(|&x| x != 0).unwrap_or(0);
        let mut hex = format!("0x{:x}", self.0[top]);
        for limb in self.0[..top].iter().rev() {
            write!(hex, "{limb:016x}").unwrap();
        }
        s.serialize_str(&hex)
    }
}

impl Lookup {
    pub fn new(height: u64, index: u64) -> Self {
        Self {
            block_number: Height(height),
            index: Height(index),
        }
    }
}

pub fn parts(query: &Lookup, app: &Row) -> Result<(Vec<u8>, Vec<u8>), serde_json::Error> {
    let mut key = Vec::new();
    let mut block = Vec::new();
    query.serialize(&mut serde_json::Serializer::new(&mut key))?;
    app.serialize(&mut serde_json::Serializer::new(&mut block))?;
    Ok((key, block))
}
