//! Archive payloads read beneath #115 0x1968f20. See RE-009-node115-archive-block-payloads.
//! These are encoded fields. The supplied hash, signatures and roots are unverified.

use crate::{EvmArchiveBlock, transaction::TransactionWire};
use alloy_consensus::Header;
use alloy_eips::eip4895::Withdrawals;
use alloy_primitives::{Address, B256, Bytes, Log, Signature};
use node115_base::l1_map::{L1Map, SMALL_CAPACITY_THRESHOLD};
use serde::{
    Deserialize, Deserializer,
    de::{self, MapAccess, SeqAccess, Visitor},
};
use std::{collections::VecDeque, fmt, marker::PhantomData};

pub type ArchiveRow =
    EvmArchiveBlock<SealedBlockWire, ReceiptWire, SystemTxWire, ReadPrecompileCalls, Address>;

#[derive(Debug, Deserialize, PartialEq, Eq)]
pub struct SealedBlockWire {
    pub header: SealedHeaderWire,
    pub body: BlockBodyWire,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
pub struct SealedHeaderWire {
    // 0x1bf345e reads the fixed bytes before 0x1bf367a reads the header.
    pub hash: B256,
    pub header: Header,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
pub struct BlockBodyWire {
    pub transactions: Vec<TransactionSignedWire>,
    pub ommers: Vec<Header>,
    pub withdrawals: Option<Withdrawals>,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
pub struct TransactionSignedWire {
    pub signature: Signature,
    pub transaction: TransactionWire,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
pub struct SystemTxWire {
    pub tx: TransactionWire,
    pub receipt: Option<ReceiptWire>,
    // The two-element sequence exits at 0x1be38ba without reading an address.
    #[serde(default)]
    pub from: Option<Address>,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
pub enum TxTypeWire {
    Legacy,
    Eip2930,
    Eip1559,
    Eip4844,
    Eip7702,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
pub struct ReceiptWire {
    pub tx_type: TxTypeWire,
    pub success: bool,
    pub cumulative_gas_used: u64,
    pub logs: Vec<Log>,
}

#[derive(Debug, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct ReadPrecompileInput {
    pub input: Bytes,
    pub gas_limit: u64,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
pub enum ReadPrecompileResult {
    Ok { gas_used: u64, bytes: Bytes },
    OutOfGas,
    Error,
    UnexpectedError,
}

pub type ReadPrecompileCalls =
    UniqueMap<Address, UniqueMap<ReadPrecompileInput, ReadPrecompileResult>>;

/// Both levels accept maps and sequences of pairs. Preserve duplicate rejection
/// for keys that deserialize to the same value from different encodings.
/// The builders at 0x2da77c0 and 0x2dabca0 sort before checking neighbors.
#[derive(Debug, PartialEq, Eq)]
pub struct UniqueMap<K, V>(pub L1Map<K, V>);

impl<K, V> Default for UniqueMap<K, V> {
    fn default() -> Self {
        Self(L1Map::default())
    }
}

impl<K: Ord, V> UniqueMap<K, V> {
    fn buffer(hint: Option<usize>) -> Vec<(K, V)> {
        // 0x279999a and 0x27b4169 cap the initial allocation at one MiB.
        Vec::with_capacity(
            hint.unwrap_or(0)
                .min((1 << 20) / size_of::<(K, V)>().max(1)),
        )
    }

    fn finish<E: de::Error>(mut entries: Vec<(K, V)>) -> Result<Self, E> {
        entries.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        if entries.windows(2).any(|pair| pair[0].0 == pair[1].0) {
            return Err(E::custom("duplicate key"));
        }
        Ok(Self(if entries.len() <= SMALL_CAPACITY_THRESHOLD {
            let mut ring = VecDeque::from(entries);
            ring.shrink_to_fit();
            L1Map::Small(ring)
        } else {
            L1Map::Large(entries.into_iter().collect())
        }))
    }
}

impl<'de, K: Deserialize<'de> + Ord, V: Deserialize<'de>> Deserialize<'de> for UniqueMap<K, V> {
    fn deserialize<D: Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        struct Entries<K, V>(PhantomData<(K, V)>);
        impl<'de, K: Deserialize<'de> + Ord, V: Deserialize<'de>> Visitor<'de> for Entries<K, V> {
            type Value = UniqueMap<K, V>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a map or a sequence of key-value pairs")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut access: A) -> Result<Self::Value, A::Error> {
                let mut entries = UniqueMap::buffer(access.size_hint());
                while let Some((key, value)) = access.next_entry()? {
                    entries.push((key, value));
                }
                UniqueMap::finish(entries)
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut access: A) -> Result<Self::Value, A::Error> {
                let mut entries = UniqueMap::buffer(access.size_hint());
                while let Some((key, value)) = access.next_element()? {
                    entries.push((key, value));
                }
                UniqueMap::finish(entries)
            }
        }
        de.deserialize_map(Entries(PhantomData))
    }
}
