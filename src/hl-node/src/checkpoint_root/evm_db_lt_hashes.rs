//! Native RocksDB 8.1.1 `EvmState` (`Ea`/`Ec`/`Es`) -> `LtHashes` rebuild and
//! `lt_hashes.json` sidecar bridge for `Node115RootReport` (slot 31 `hyper_evm`).
//!
//! Binary anchors (`RE-009-node115-checkpoint-hash-batches`, `RE-009-node115-checkpoint-hash-cache`):
//! - `0x3c29090`: `Ea` (`DbKind::EvmStateAccounts`) 92-byte element `address[20] || balance_be[32] || nonce_be[8] || code_hash[32]`
//! - `0x3c29210`: `Ec` (`DbKind::EvmStateContracts`) element `code_hash[32] || original_bytecode`
//! - `0x3c29370`: `Es` (`DbKind::EvmStateStorage`) 84-byte element `address[20] || slot_be[32] || value_be[32]`
//! - `0x3c27f30..0x3c28210`: `LT_HASH_REBUILD_BATCH_SIZE` (`1_000_000`) batch fold via `LtHash::from_rebuild_batches`
//! - `0x422e730` / `0x422f1cd`: `{dir}/lt_hashes.json` native JSON sidecar read/write

use std::{fmt, fs, io, path::Path};

use alloy_primitives::{U256, hex};
use node115_abci::lt_hash::{LT_HASH_BYTES, LT_HASH_REBUILD_BATCH_SIZE, LtHash, LtHashes};
use node115_db::db_hub::{DbKind, decode_storage_value};
use node115_rocksdb_checkpoint::{NativeShardKvStore, OwnedDatabase};
use serde::{
    Deserialize, Serialize, Serializer,
    de::{self, Deserializer, SeqAccess, Visitor},
};

/// `keccak256(b"")` (`KECCAK_EMPTY`), default `code_hash` for `#115` `Ea` accounts.
pub const KECCAK_EMPTY: [u8; 32] = [
    0xc5, 0xd2, 0x46, 0x01, 0x86, 0xf7, 0x23, 0x3c, 0x92, 0x7e, 0x7d, 0xb2, 0xdc, 0xc7, 0x03, 0xc0,
    0xe5, 0x00, 0xb6, 0x53, 0xca, 0x82, 0x27, 0x3b, 0x7b, 0xfa, 0xd8, 0x04, 0x5d, 0x85, 0xa4, 0x70,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CodeHash([u8; 32]);

// #115 0x167a9c0 and 0x167afd0 strip lowercase "0x" only.
// The local hex crate also strips "0X". Reject that prefix before decoding.
fn code_text<E: de::Error>(text: &str) -> Result<&str, E> {
    if text.starts_with("0X") {
        Err(E::custom("unexpected uppercase hex prefix"))
    } else {
        Ok(text)
    }
}

struct CodeHashVisitor;

impl<'de> Visitor<'de> for CodeHashVisitor {
    type Value = CodeHash;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("32-byte binary value")
    }

    fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
        let arr: [u8; 32] = v
            .try_into()
            .map_err(|_| E::invalid_length(v.len(), &self))?;
        Ok(CodeHash(arr))
    }

    fn visit_str<E: de::Error>(self, text: &str) -> Result<Self::Value, E> {
        let mut hash = [0; 32];
        hex::decode_to_slice(code_text::<E>(text)?, &mut hash).map_err(E::custom)?;
        Ok(CodeHash(hash))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut out = [0u8; 32];
        for (i, slot) in out.iter_mut().enumerate() {
            *slot = seq
                .next_element()?
                .ok_or_else(|| de::Error::invalid_length(i, &self))?;
        }
        // 0x3d44f22..0x3d44fc5 probes one more u8. Only a successfully
        // decoded extra byte takes the length error. rmp-serde checks leftovers.
        if let Ok(Some(_)) = seq.next_element::<u8>() {
            return Err(de::Error::invalid_length(33, &self));
        }
        Ok(CodeHash(out))
    }
}

impl<'de> Deserialize<'de> for CodeHash {
    fn deserialize<D: Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        de.deserialize_bytes(CodeHashVisitor)
    }
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
struct EvmAccountRow {
    #[serde(rename = "b", alias = "balance", default)]
    // 0x3262fcd uses the binary U256 reader. The code hash has a
    // separate reader at 0x3262eae which also accepts arrays and hex.
    balance: U256,
    #[serde(rename = "n", alias = "nonce", default)]
    nonce: u64,
    #[serde(rename = "c", alias = "code_hash", default = "default_code_hash")]
    code_hash: CodeHash,
}

fn default_code_hash() -> CodeHash {
    CodeHash(KECCAK_EMPTY)
}

struct ByteBufVisitor;

impl<'de> Visitor<'de> for ByteBufVisitor {
    type Value = Vec<u8>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("byte buffer")
    }

    fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
        Ok(v.to_vec())
    }

    fn visit_str<E: de::Error>(self, text: &str) -> Result<Self::Value, E> {
        hex::decode(code_text::<E>(text)?).map_err(E::custom)
    }

    fn visit_byte_buf<E: de::Error>(self, v: Vec<u8>) -> Result<Self::Value, E> {
        Ok(v)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut out = Vec::with_capacity(seq.size_hint().unwrap_or(0).min(4096));
        while let Some(b) = seq.next_element()? {
            out.push(b);
        }
        Ok(out)
    }
}

struct ByteBuf(Vec<u8>);

impl<'de> Deserialize<'de> for ByteBuf {
    fn deserialize<D: Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        de.deserialize_byte_buf(ByteBufVisitor).map(Self)
    }
}

fn decode_rmp<'de, T: Deserialize<'de>>(value: &'de [u8]) -> Option<T> {
    let mut de = rmp_serde::Deserializer::from_read_ref(value);
    de.set_max_depth(32);
    T::deserialize(&mut de).ok()
}

/// Encode one `Ea` account row into the 92-byte `#115` `LtHash` preimage (`0x3c29090`).
pub fn encode_account_row(suffix: &[u8], value: &[u8]) -> Option<Vec<u8>> {
    let address: &[u8; 20] = suffix.try_into().ok()?;
    let account: EvmAccountRow = decode_rmp(value)?;
    let mut out = Vec::with_capacity(92);
    out.extend_from_slice(address);
    out.extend_from_slice(&account.balance.to_be_bytes::<32>());
    out.extend_from_slice(&account.nonce.to_be_bytes());
    out.extend_from_slice(&account.code_hash.0);
    Some(out)
}

/// Encode one `Ec` contract row into the `#115` `LtHash` preimage (`0x3c29210`),
/// applying the EIP-7702 delegation marker check (`0xef 0x01 0x00` + 20-byte address).
pub fn encode_contract_row(suffix: &[u8], value: &[u8]) -> Option<Vec<u8>> {
    let code_hash: &[u8; 32] = suffix.try_into().ok()?;
    let raw = decode_rmp::<ByteBuf>(value)?.0;
    if raw.starts_with(&[0xef, 0x01]) && (raw.len() != 23 || raw[2] != 0) {
        return None;
    }
    let mut out = Vec::with_capacity(32 + raw.len());
    out.extend_from_slice(code_hash);
    out.extend_from_slice(&raw);
    Some(out)
}

/// Encode one `Es` storage row into the 84-byte `#115` `LtHash` preimage (`0x3c29370`).
pub fn encode_storage_row(suffix: &[u8], value: &[u8]) -> Option<Vec<u8>> {
    let key: &[u8; 52] = suffix.try_into().ok()?;
    let decoded = decode_storage_value(value).ok()?;
    let mut out = Vec::with_capacity(84);
    out.extend_from_slice(key);
    for limb in decoded.limbs.iter().rev() {
        out.extend_from_slice(&limb.to_be_bytes());
    }
    Some(out)
}

fn merge(total: &mut LtHash, batch: &LtHash) {
    *total = LtHash::from_rebuild_batches([&total.to_record_bytes(), &batch.to_record_bytes()]);
}

fn fold_rows(
    rows: &[(Vec<u8>, Vec<u8>)],
    prefix: &[u8; 2],
    encode: fn(&[u8], &[u8]) -> Option<Vec<u8>>,
) -> LtHash {
    let mut total = LtHash::new();
    let mut batch = LtHash::new();
    for (key, value) in rows {
        let Some(suffix) = key.strip_prefix(prefix.as_slice()) else {
            break;
        };
        let Some(element) = encode(suffix, value) else {
            continue;
        };
        batch.mix_in(&element);
        if batch.n_elements == LT_HASH_REBUILD_BATCH_SIZE as u64 {
            merge(&mut total, &batch);
            batch = LtHash::new();
        }
    }
    if batch.n_elements != 0 {
        merge(&mut total, &batch);
    }
    total
}

/// Rebuild all three `#115` EVM `LtHashes` (`Ea`, `Ec`, `Es`) directly from an
/// open native RocksDB 8.1.1 `OwnedDatabase` handle for `RocksDbShard::EvmState`.
pub fn rebuild_evm_lt_hashes(evm_db: &OwnedDatabase) -> io::Result<LtHashes> {
    let accounts = evm_db.scan_prefix(DbKind::EvmStateAccounts.prefix_bytes())?;
    let contracts = evm_db.scan_prefix(DbKind::EvmStateContracts.prefix_bytes())?;
    let storage = evm_db.scan_prefix(DbKind::EvmStateStorage.prefix_bytes())?;
    Ok(LtHashes {
        accounts_hash: fold_rows(&accounts, DbKind::EvmStateAccounts.prefix_bytes(), encode_account_row),
        contracts_hash: fold_rows(&contracts, DbKind::EvmStateContracts.prefix_bytes(), encode_contract_row),
        storage_hash: fold_rows(&storage, DbKind::EvmStateStorage.prefix_bytes(), encode_storage_row),
    })
}

/// Rebuild all three `#115` EVM `LtHashes` (`Ea`, `Ec`, `Es`) directly from an
/// open `NativeShardKvStore` for `RocksDbShard::EvmState`.
pub fn rebuild_evm_lt_hashes_from_kv(evm_kv: &NativeShardKvStore) -> io::Result<LtHashes> {
    let accounts = evm_kv.scan_prefix(DbKind::EvmStateAccounts.prefix_bytes())?;
    let contracts = evm_kv.scan_prefix(DbKind::EvmStateContracts.prefix_bytes())?;
    let storage = evm_kv.scan_prefix(DbKind::EvmStateStorage.prefix_bytes())?;
    Ok(LtHashes {
        accounts_hash: fold_rows(&accounts, DbKind::EvmStateAccounts.prefix_bytes(), encode_account_row),
        contracts_hash: fold_rows(&contracts, DbKind::EvmStateContracts.prefix_bytes(), encode_contract_row),
        storage_hash: fold_rows(&storage, DbKind::EvmStateStorage.prefix_bytes(), encode_storage_row),
    })
}

// --- Native `{dir}/lt_hashes.json` sidecar codec (`0x422e730` / `0x422f1cd`) ---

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
        Ok(hash)
    }
}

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
#[serde(rename = "LtHash")]
struct SidecarRecord {
    n_elements: u64,
    n_bytes: u64,
    hash: RawHash,
}

impl From<SidecarRecord> for LtHash {
    fn from(r: SidecarRecord) -> Self {
        Self {
            n_elements: r.n_elements,
            n_bytes: r.n_bytes,
            hash: r.hash.0,
        }
    }
}

impl From<&LtHash> for SidecarRecord {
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
struct SidecarRecords {
    accounts_hash: SidecarRecord,
    contracts_hash: SidecarRecord,
    storage_hash: SidecarRecord,
}

impl From<SidecarRecords> for LtHashes {
    fn from(r: SidecarRecords) -> Self {
        Self {
            accounts_hash: r.accounts_hash.into(),
            contracts_hash: r.contracts_hash.into(),
            storage_hash: r.storage_hash.into(),
        }
    }
}

impl From<&LtHashes> for SidecarRecords {
    fn from(r: &LtHashes) -> Self {
        Self {
            accounts_hash: (&r.accounts_hash).into(),
            contracts_hash: (&r.contracts_hash).into(),
            storage_hash: (&r.storage_hash).into(),
        }
    }
}

/// Decode one native `#115` `lt_hashes.json` document (`0x422e730`).
pub fn decode_lt_hashes_sidecar(bytes: &[u8]) -> serde_json::Result<LtHashes> {
    let text = std::str::from_utf8(bytes).map_err(de::Error::custom)?;
    serde_json::from_str::<SidecarRecords>(text).map(Into::into)
}

/// Encode one native `#115` `lt_hashes.json` document (`0x422f1cd`).
pub fn encode_lt_hashes_sidecar(hashes: &LtHashes) -> serde_json::Result<Vec<u8>> {
    serde_json::to_vec_pretty(&SidecarRecords::from(hashes))
}

/// Read `{dir}/lt_hashes.json` per `#115` `read_from_file::<LtHashes>` (`0x422e730`),
/// rejecting non-regular paths before opening.
pub fn read_lt_hashes_sidecar(dir: &Path) -> Result<LtHashes, String> {
    let path = dir.join("lt_hashes.json");
    if !path.is_file() {
        return Err(format!("missing file: {}", path.display()));
    }
    let text = fs::read_to_string(&path)
        .map_err(|e| format!("read_to_string: {}: {e}", path.display()))?;
    serde_json::from_str::<SidecarRecords>(&text)
        .map(Into::into)
        .map_err(|e| format!("serde_json::from_str: {}: {e}", path.display()))
}

/// Load `{checkpoint_dir}/lt_hashes.json` if valid, otherwise rebuild all three
/// lanes from the native RocksDB `EvmState` handle and persist the sidecar.
/// Mirroring `#115` (`RE-009-node115-checkpoint-hash-cache`), save status is
/// diagnostic and returned separately from the resolved `LtHashes`.
pub fn load_or_rebuild_evm_lt_hashes(
    checkpoint_dir: &Path,
    evm_db: &OwnedDatabase,
) -> io::Result<(LtHashes, io::Result<()>)> {
    let hashes = match read_lt_hashes_sidecar(checkpoint_dir) {
        Ok(cached) => cached,
        Err(_) => rebuild_evm_lt_hashes(evm_db)?,
    };
    let save_path = checkpoint_dir.join("lt_hashes.json");
    let save_result = encode_lt_hashes_sidecar(&hashes)
        .map_err(io::Error::other)
        .and_then(|bytes| fs::write(&save_path, bytes));
    Ok((hashes, save_result))
}
