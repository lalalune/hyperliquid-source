#![forbid(unsafe_code)]
//! Database rows feeding the three #115 checkpoint hash accumulators.
//! See RE-009-node115-checkpoint-hash-batches. Targets a sorted, unchanging
//! EvmState view. It does not authenticate a supplied cache or checkpoint.

pub mod cache;
pub mod dispatch;
pub mod exchange;

use node115_abci::lt_hash::{LT_HASH_REBUILD_BATCH_SIZE, LtHash, LtHashes};
use node115_db::db_hub::{DbKind, decode_storage_value};
use revm_bytecode::{
    Bytecode,
    primitives::{Address, B256, Bytes, KECCAK_EMPTY, U256},
};
use serde::Deserialize;

// The #115 text paths at 0x167a9c0 and 0x167afd0 strip only lowercase
// "0x". Guard the local Alloy extension without changing its byte and
// sequence readers or interpreting a binary prefix as text.
fn stored_code<'de, D, T>(de: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    use serde::de::{self, SeqAccess, Visitor, value};
    use std::{fmt, marker::PhantomData};

    struct Code<T>(PhantomData<T>);
    impl<'de, T: Deserialize<'de>> Visitor<'de> for Code<T> {
        type Value = T;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("code bytes or hexadecimal digits")
        }

        fn visit_bytes<E: de::Error>(self, bytes: &[u8]) -> Result<T, E> {
            T::deserialize(value::BytesDeserializer::new(bytes))
        }

        fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<T, A::Error> {
            T::deserialize(value::SeqAccessDeserializer::new(seq))
        }

        fn visit_str<E: de::Error>(self, text: &str) -> Result<T, E> {
            if text.starts_with("0X") {
                return Err(E::custom("unexpected uppercase hex prefix"));
            }
            T::deserialize(value::StrDeserializer::new(text))
        }
    }

    if de.is_human_readable() {
        return T::deserialize(de);
    }
    de.deserialize_bytes(Code(PhantomData))
}

#[derive(Deserialize)]
struct ContractBytes(#[serde(deserialize_with = "stored_code")] Bytes);

#[derive(Debug, Deserialize, PartialEq, Eq)]
pub struct Account {
    #[serde(rename = "b", alias = "balance", default)]
    pub balance: U256,
    #[serde(rename = "n", alias = "nonce", default)]
    pub nonce: u64,
    #[serde(
        rename = "c",
        alias = "code_hash",
        default = "empty_code",
        deserialize_with = "stored_code"
    )]
    pub code_hash: B256,
}

fn empty_code() -> B256 {
    KECCAK_EMPTY
}

/// The database namespace is excluded from the hash input. 0x3c29090
/// emits the nonce between the balance and code hash.
#[inline(never)]
pub fn account_element(address: &Address, account: &Account) -> Vec<u8> {
    let key = address.to_vec();
    let mut value = [0; 72];
    value[..32].copy_from_slice(&account.balance.to_be_bytes::<32>());
    value[32..40].copy_from_slice(&account.nonce.to_be_bytes());
    value[40..].copy_from_slice(account.code_hash.as_slice());
    let value = value.to_vec();
    [key, value].concat()
}

/// 0x3c29210 bounds the copy by the original code length, including for
/// a legacy bytecode object with extra analysis padding.
#[inline(never)]
pub fn contract_element(hash: &B256, code: &Bytecode) -> Vec<u8> {
    [hash.to_vec(), code.original_byte_slice().to_vec()].concat()
}

#[inline(never)]
fn storage_value(word: &U256) -> Vec<u8> {
    let mut bytes = word.as_le_slice().to_vec();
    bytes.reverse();
    bytes
}

/// #115 copies four slot limbs starting at +0 and the address at +32.
/// The value begins at +56 in the buffered record.
#[repr(C)]
pub struct StorageKey {
    pub slot: U256,
    pub address: Address,
}

/// The slot and value are both big-endian in the preimage even though
/// the 88-byte intermediate row carries both integers in native order.
#[inline(never)]
pub fn storage_element(key: &StorageKey, value: &U256) -> Vec<u8> {
    let mut encoded_key = [0; 52];
    encoded_key[..20].copy_from_slice(key.address.as_slice());
    encoded_key[20..].copy_from_slice(&key.slot.to_be_bytes::<32>());
    let encoded_key = encoded_key.to_vec();
    [encoded_key, storage_value(value)].concat()
}

fn decode<'de, T: Deserialize<'de>>(value: &'de [u8]) -> Option<T> {
    let mut de = rmp_serde::Deserializer::from_read_ref(value);
    de.set_max_depth(32);
    T::deserialize(&mut de).ok()
}

fn account(key: &[u8], value: &[u8]) -> Option<Vec<u8>> {
    let address = Address::from(<[u8; 20]>::try_from(key).ok()?);
    Some(account_element(&address, &decode(value)?))
}

fn contract(key: &[u8], value: &[u8]) -> Option<Vec<u8>> {
    let hash = B256::from(<[u8; 32]>::try_from(key).ok()?);
    let ContractBytes(raw) = decode(value)?;
    let code = Bytecode::new_raw_checked(raw).ok()?;
    Some(contract_element(&hash, &code))
}

fn storage(key: &[u8], value: &[u8]) -> Option<Vec<u8>> {
    let key: &[u8; 52] = key.try_into().ok()?;
    let address = Address::from_slice(&key[..20]);
    let slot = U256::from_be_slice(&key[20..]);
    let word = U256::from_limbs(decode_storage_value(value).ok()?.limbs);
    Some(storage_element(&StorageKey { slot, address }, &word))
}

fn merge(total: &mut LtHash, batch: &LtHash) {
    *total = LtHash::from_rebuild_batches([&total.to_record_bytes(), &batch.to_record_bytes()]);
}

fn scan<K: AsRef<[u8]>, V: AsRef<[u8]>, E>(
    rows: impl IntoIterator<Item = Result<(K, V), E>>,
    prefix: &[u8],
    encode: fn(&[u8], &[u8]) -> Option<Vec<u8>>,
    limit: usize,
    mut total: LtHash,
) -> Result<LtHash, E> {
    let mut batch = LtHash::new();
    for item in rows {
        let (key, value) = item?;
        let Some(suffix) = key.as_ref().strip_prefix(prefix) else {
            break;
        };
        let Some(bytes) = encode(suffix, value.as_ref()) else {
            continue;
        };
        batch.mix_in(&bytes);
        if batch.n_elements == limit as u64 {
            merge(&mut total, &batch);
            batch = LtHash::new();
        }
    }
    if batch.n_elements != 0 {
        merge(&mut total, &batch);
    }
    Ok(total)
}

/// Scan one EVM state table starting at its two-byte prefix. The three
/// #115 constructors pass a zero record and a limit of 1,000,000. Their
/// scan callees copy the initial 0x810 bytes before consuming any rows.
///
/// # Panics
/// The kind must be an EVM state table and the batch limit must be positive.
pub fn rebuild_table<K: AsRef<[u8]>, V: AsRef<[u8]>, E>(
    kind: DbKind,
    rows: impl IntoIterator<Item = Result<(K, V), E>>,
    limit: usize,
    initial: LtHash,
) -> Result<LtHash, E> {
    assert!(limit > 0);
    let encode = match kind {
        DbKind::EvmStateAccounts => account,
        DbKind::EvmStateContracts => contract,
        DbKind::EvmStateStorage => storage,
        _ => panic!("expected EVM state table"),
    };
    scan(rows, kind.prefix_bytes(), encode, limit, initial)
}

/// Supply an ascending iterator starting at each requested prefix.
/// Malformed rows are skipped. Iterator failures are surfaced to the caller.
/// The local fold streams elements without materializing a million-row vector.
pub fn rebuild<K, V, E, I>(mut seek: impl FnMut(&'static [u8; 2]) -> I) -> Result<LtHashes, E>
where
    K: AsRef<[u8]>,
    V: AsRef<[u8]>,
    I: IntoIterator<Item = Result<(K, V), E>>,
{
    let mut load = |kind: DbKind, codec| {
        let prefix = kind.prefix_bytes();
        scan(
            seek(prefix),
            prefix,
            codec,
            LT_HASH_REBUILD_BATCH_SIZE,
            LtHash::new(),
        )
    };
    Ok(LtHashes {
        accounts_hash: load(DbKind::EvmStateAccounts, account)?,
        contracts_hash: load(DbKind::EvmStateContracts, contract)?,
        storage_hash: load(DbKind::EvmStateStorage, storage)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn binary(data: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0xc4, u8::try_from(data.len()).unwrap()];
        bytes.extend(data);
        bytes
    }

    #[test]
    fn checkpoint_hex_prefix_only_applies_to_valid_text() {
        let account_hash = |encoded: &[u8]| {
            let mut row = b"\x81\xa1c".to_vec();
            row.extend(encoded);
            account(&[0; 20], &row).map(|v| v[60..].to_vec())
        };
        let bytecode = |encoded: &[u8]| contract(&[0; 32], encoded).map(|v| v[32..].to_vec());
        for decode in [
            &account_hash as &dyn Fn(&[u8]) -> Option<Vec<u8>>,
            &bytecode,
        ] {
            for prefix in ["", "0x", "0X", "0x0X"] {
                let text = format!("{prefix}{}", "aB".repeat(32));
                let mut encoded = vec![0xd9, text.len() as u8];
                encoded.extend(text.as_bytes());
                assert_eq!(
                    decode(&encoded),
                    matches!(prefix, "" | "0x").then(|| vec![0xab; 32])
                );
            }
            let mut bytes = [0; 32];
            bytes[..2].copy_from_slice(b"0X");
            assert_eq!(decode(&binary(&bytes)), Some(bytes.to_vec()));
            bytes[31] = 255;
            let mut invalid_text = binary(&bytes);
            invalid_text[0] = 0xd9;
            assert_eq!(decode(&invalid_text), Some(bytes.to_vec()));
        }
        assert_eq!(bytecode(b"\xa20X"), None);
        assert_eq!(bytecode(b"\xa20x"), Some(vec![]));
    }

    #[test]
    fn account_fields_alias_and_default() {
        let address = [0x43; 20];
        let empty = account(&address, b"\x80").unwrap();
        assert_eq!(empty.len(), 92);
        assert_eq!(empty[..20], address);
        assert_eq!(empty[20..60], [0; 40]);
        assert_eq!(empty[60..], *KECCAK_EMPTY);
        assert_eq!(account(&address, b"\x90").unwrap(), empty);
        assert_eq!(account(&address, b"\x81\xa1n\0\xc1").unwrap(), empty);
        assert!(account(&address, b"\x82\xa1n\x05\xa5nonce\x05").is_none());
        assert!(account(&address, b"\x81\xa1n\xff").is_none());
        assert!(account(&address[..19], b"\x80").is_none());
        let balance: Vec<_> = (0..32).collect();
        let code_hash: Vec<_> = (32..64).collect();
        let mut data = vec![0x93];
        data.extend(binary(&balance));
        data.push(0xcf);
        data.extend(u64::MAX.to_be_bytes());
        data.extend(binary(&code_hash));
        let expected = [address.as_slice(), &balance, &[255; 8], &code_hash].concat();
        assert_eq!(account(&address, &data).unwrap(), expected);
        data[0] = 0x94;
        data.push(0xc0);
        assert!(account(&address, &data).is_none());
        let mut map = b"\x84\xa3foo\x91\xc0\xa9code_hash".to_vec();
        map.extend(binary(&code_hash));
        map.extend(b"\xa7balance");
        map.extend(binary(&balance));
        map.extend(b"\xa5nonce\xcf");
        map.extend(u64::MAX.to_be_bytes());
        assert_eq!(account(&address, &map).unwrap(), expected);
        map[0] = 0x85;
        map.extend(b"\xa1b");
        map.extend(binary(&balance));
        assert!(account(&address, &map).is_none());
    }

    #[test]
    fn contract_original_length_and_delegation_marker() {
        let hash = [0x9a; 32];
        for code in [
            vec![],
            vec![0xef],
            vec![0x7f],
            vec![0xef, 0, 1],
            vec![0x5b, 0x60, 0x10],
        ] {
            let actual = contract(&hash, &binary(&code)).unwrap();
            assert_eq!(actual[..32], hash);
            assert_eq!(actual[32..], code);
        }
        for length in [22, 23, 24] {
            let mut code = vec![0; length];
            code[0] = 0xef;
            code[1] = 1;
            assert_eq!(contract(&hash, &binary(&code)).is_some(), length == 23);
            code[2] = 1;
            assert!(contract(&hash, &binary(&code)).is_none());
        }
        assert!(contract(&hash[..31], &binary(&[])).is_none());
        assert!(contract(&hash, b"\xc4\x02\x00").is_none());
    }

    #[test]
    fn storage_key_and_value_byte_order() {
        assert_eq!(std::mem::offset_of!(StorageKey, slot), 0);
        assert_eq!(std::mem::offset_of!(StorageKey, address), 32);
        assert_eq!(std::mem::size_of::<StorageKey>(), 56);
        let key: Vec<_> = (1..=52).collect();
        let value: Vec<_> = (53..=84).collect();
        let expected: Vec<_> = (1..=84).collect();
        let mut encoded = binary(&value);
        assert_eq!(storage(&key, &encoded).unwrap(), expected);
        encoded.extend([0x90, 0]);
        assert_eq!(storage(&key, &encoded).unwrap(), expected);
        assert!(storage(&key, &binary(&value[..31])).is_none());
        assert!(storage(&key, &binary(&[0; 33])).is_none());
        assert!(storage(&key[..51], &encoded).is_none());
        assert!(storage(&[0; 53], &encoded).is_none());
    }

    #[test]
    fn full_and_partial_folds_skip_invalid_rows_and_stop_on_prefix_exit() {
        let mut expected = LtHash::new();
        let mut rows: Vec<Result<(Vec<u8>, Vec<u8>), u8>> = Vec::new();
        for i in 1..=5u8 {
            let suffix = [i; 52];
            let key = [b"Es".as_slice(), &suffix].concat();
            let word = [i + 16; 32];
            rows.push(Ok((key[..53].to_vec(), binary(&word))));
            rows.push(Ok((key.clone(), binary(&word))));
            rows.push(Ok(([key, vec![i]].concat(), vec![0xc1])));
            expected.mix_in(&[suffix.as_slice(), &word].concat());
            for limit in [1, 2, 3, LT_HASH_REBUILD_BATCH_SIZE] {
                assert_eq!(
                    rebuild_table(DbKind::EvmStateStorage, rows.clone(), limit, LtHash::new())
                        .unwrap(),
                    expected
                );
            }
        }
        let mut seed = LtHash::new();
        seed.mix_in(b"seed");
        let mut seeded = expected.clone();
        seeded.mix_in(b"seed");
        assert_eq!(
            rebuild_table(DbKind::EvmStateStorage, rows.clone(), 3, seed).unwrap(),
            seeded
        );
        let mut broken = rows.clone();
        broken.push(Err(7));
        assert_eq!(
            rebuild_table(DbKind::EvmStateStorage, broken, 2, LtHash::new()),
            Err(7)
        );
        rows.push(Ok((b"Et".to_vec(), vec![])));
        rows.push(Err(8));
        assert_eq!(
            rebuild_table(DbKind::EvmStateStorage, rows, 2, LtHash::new()).unwrap(),
            expected
        );
        assert_eq!(expected.n_bytes, 420);
    }
}
