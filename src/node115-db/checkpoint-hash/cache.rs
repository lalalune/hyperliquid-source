//! The native JSON branch for the #115 EVM checkpoint cache.
//! See RE-009-node115-checkpoint-hash-cache. A successful parse is not
//! an integrity check against a database or a checkpoint height.

use node115_abci::lt_hash::{LT_HASH_BYTES, LtHash, LtHashes};
use serde::de::{self, Deserializer, SeqAccess, Visitor};
use serde::{Deserialize, Serialize, Serializer};
use std::{fmt, io};

struct HashBytes;

impl<'de> Visitor<'de> for HashBytes {
    type Value = [u8; LT_HASH_BYTES];

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "exactly {LT_HASH_BYTES} bytes")
    }

    fn visit_bytes<E: de::Error>(self, bytes: &[u8]) -> Result<Self::Value, E> {
        bytes
            .try_into()
            .map_err(|_| E::invalid_length(bytes.len(), &self))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut hash = [0; LT_HASH_BYTES];
        for (i, byte) in hash.iter_mut().enumerate() {
            *byte = seq
                .next_element()?
                .ok_or_else(|| de::Error::invalid_length(i, &self))?;
        }
        // The JSON deserializer checks the closing bracket after the visitor returns.
        Ok(hash)
    }
}

// RawHash selects deserialize_bytes and serialize_bytes for the fixed-size payload.
struct RawHash([u8; LT_HASH_BYTES]);

impl<'de> Deserialize<'de> for RawHash {
    fn deserialize<D: Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        de.deserialize_bytes(HashBytes).map(Self)
    }
}

impl Serialize for RawHash {
    fn serialize<S: Serializer>(&self, out: S) -> Result<S::Ok, S::Error> {
        out.serialize_bytes(&self.0)
    }
}

#[derive(Deserialize, Serialize)]
// Serde reads counters first in a sequence. The native record places them last.
#[serde(rename = "LtHash")]
struct Record {
    n_elements: u64,
    n_bytes: u64,
    hash: RawHash,
}

impl From<Record> for LtHash {
    fn from(r: Record) -> Self {
        Self {
            n_elements: r.n_elements,
            n_bytes: r.n_bytes,
            hash: r.hash.0,
        }
    }
}

impl From<&LtHash> for Record {
    fn from(r: &LtHash) -> Self {
        Self {
            n_elements: r.n_elements,
            n_bytes: r.n_bytes,
            hash: RawHash(r.hash),
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(rename = "LtHashes")]
struct Records {
    accounts_hash: Record,
    contracts_hash: Record,
    storage_hash: Record,
}

impl From<Records> for LtHashes {
    fn from(r: Records) -> Self {
        Self {
            accounts_hash: r.accounts_hash.into(),
            contracts_hash: r.contracts_hash.into(),
            storage_hash: r.storage_hash.into(),
        }
    }
}

impl From<&LtHashes> for Records {
    fn from(r: &LtHashes) -> Self {
        Self {
            accounts_hash: (&r.accounts_hash).into(),
            contracts_hash: (&r.contracts_hash).into(),
            storage_hash: (&r.storage_hash).into(),
        }
    }
}

/// Read one native `lt_hashes.json` document, including its end check.
/// The ABCI fixture's hexadecimal projection is a separate format.
pub fn decode(bytes: &[u8]) -> serde_json::Result<LtHashes> {
    // 0x422e8ea uses std::fs::read_to_string before entering the JSON reader.
    let text = std::str::from_utf8(bytes).map_err(de::Error::custom)?;
    serde_json::from_str::<Records>(text).map(Into::into)
}

/// 0x422f1cd installs two ASCII spaces as the indent. This writer emits
/// one decimal byte per line, with no newline following the outer brace.
pub fn encode(hashes: &LtHashes) -> serde_json::Result<Vec<u8>> {
    serde_json::to_vec_pretty(&Records::from(hashes))
}

/// Select all three cached values or reconstruct all three. Both paths
/// attempt a save. The save status is diagnostic and never replaces a
/// successful selection. The caller supplies the immutable view and I/O.
pub fn load_or_rebuild<E>(
    input: io::Result<&[u8]>,
    rebuild: impl FnOnce() -> Result<LtHashes, E>,
    save: impl FnOnce(&[u8]) -> io::Result<()>,
) -> Result<(LtHashes, io::Result<()>), E> {
    let hashes = match input.ok().and_then(|bytes| decode(bytes).ok()) {
        Some(hashes) => hashes,
        None => rebuild()?,
    };
    let written = encode(&hashes)
        .map_err(io::Error::other)
        .and_then(|bytes| save(&bytes));
    Ok((hashes, written))
}
