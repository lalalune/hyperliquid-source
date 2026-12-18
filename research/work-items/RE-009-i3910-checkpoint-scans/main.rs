#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use std::{hint::black_box, marker::PhantomData, sync::Arc};

use rows::rowerror::Error;
#[cfg(account)]
use {revm_bytecode::primitives::Address, rows::Account};
#[cfg(contract)]
use {revm_bytecode::primitives::B256, rows::StoredCode};
#[cfg(slot)]
use {
    revm_bytecode::primitives::{Address, U256},
    rows::SlotKey,
};
#[cfg(account)]
type K = Address;
#[cfg(account)]
type V = Account;
#[cfg(slot)]
type K = SlotKey;
#[cfg(slot)]
type V = U256;
#[cfg(contract)]
type K = B256;
#[cfg(contract)]
type V = StoredCode;
struct Table<K, V> {
    prefix: Vec<u8>,
    db: Arc<rocksdb::DB>,
    types: PhantomData<(K, V)>,
}
trait Key: Sized {
    fn parse(input: &[u8]) -> Option<Self>;
}
#[cfg(account)]
impl Key for Address {
    fn parse(input: &[u8]) -> Option<Self> {
        (input.len() == 20).then(|| Self::from_slice(input))
    }
}

#[cfg(slot)]
impl Key for SlotKey {
    fn parse(input: &[u8]) -> Option<Self> {
        if input.len() != 52 {
            return None;
        }
        Some(Self {
            address: Address::from_slice(&input[..20]),
            slot: U256::from_be_bytes::<32>(input[20..].try_into().unwrap()),
        })
    }
}

#[cfg(contract)]
impl Key for B256 {
    fn parse(input: &[u8]) -> Option<Self> {
        (input.len() == 32).then(|| Self::from_slice(input))
    }
}
#[inline]
fn from_rmp<V: serde::de::DeserializeOwned>(input: &[u8]) -> Result<V, rmp_serde::decode::Error> {
    let mut d = rmp_serde::Deserializer::from_read_ref(input);
    d.set_max_depth(32);
    V::deserialize(&mut d)
}
#[inline(never)]
fn decode<V: serde::de::DeserializeOwned>(input: &[u8]) -> Result<V, Error> {
    from_rmp(input)
        .map_err(|e| Error::Owned4(format!("{e}: {}", base64::encode(input)).into_bytes()))
}
use node115_abci::blake3::blake3_xof;
use rayon::prelude::*;
#[repr(C)]
#[derive(Clone)]
struct Digest {
    hash: [u8; 2048],
    count: u64,
    bytes: u64,
}
#[inline(always)]
fn combine(mut left: Digest, right: Digest) -> Digest {
    left.count = sat(right.count, left.count);
    left.bytes = sat(left.bytes, right.bytes);
    for (x, y) in left
        .hash
        .as_chunks_mut::<2>()
        .0
        .iter_mut()
        .zip(right.hash.as_chunks::<2>().0)
    {
        *x = u16::from_be_bytes(*x)
            .wrapping_add(u16::from_be_bytes(*y))
            .to_be_bytes();
    }
    left
}

#[inline(always)]
fn sat(a: u64, b: u64) -> u64 {
    let (s, of) = a.overflowing_add(b);
    if of {
        a.saturating_add(b)
    } else {
        s
    }
}

#[cfg(account)]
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
#[cfg(account)]
fn insert((k, v): &(Address, Account)) -> Digest {
    let raw = account_element(k, v);
    let mut h = Digest {
        hash: [0; 2048],
        count: 1,
        bytes: raw.len() as u64,
    };
    blake3_xof(&raw, &mut h.hash);
    h
}

#[cfg(slot)]
#[inline(never)]
fn element(k: &SlotKey, v: &U256) -> Vec<u8> {
    let mut key = [0; 52];
    key[..20].copy_from_slice(k.address.as_slice());
    key[20..].copy_from_slice(&k.slot.to_be_bytes::<32>());
    let mut val = v.as_le_slice().to_vec();
    val.reverse();
    [key.to_vec(), val].concat()
}
#[cfg(slot)]
fn insert((k, v): &(SlotKey, U256)) -> Digest {
    let raw = element(k, v);
    let mut h = Digest {
        hash: [0; 2048],
        count: 1,
        bytes: raw.len() as u64,
    };
    blake3_xof(&raw, &mut h.hash);
    h
}

#[cfg(contract)]
#[inline(never)]
fn contract_element(hash: &B256, code: &StoredCode) -> Vec<u8> {
    [hash.to_vec(), code.0.original_byte_slice().to_vec()].concat()
}
#[cfg(contract)]
fn insert((k, v): &(B256, StoredCode)) -> Digest {
    let raw = contract_element(k, v);
    let mut h = Digest {
        hash: [0; 2048],
        count: 1,
        bytes: raw.len() as u64,
    };
    blake3_xof(&raw, &mut h.hash);
    h
}
impl Table<K, V> {
    #[inline(never)]
    fn checkpoint(&self, n: usize, init: Digest) -> Digest {
        self.scan(n, init, insert, combine)
    }
    fn scan<T: Clone + Send + Sync, F, G>(&self, n: usize, init: T, add: F, merge: G) -> T
    where
        F: Fn(&(K, V)) -> T + Sync,
        G: Fn(T, T) -> T + Sync,
    {
        let mut acc = init.clone();
        let mut rows = Vec::with_capacity(n);
        let mut iter = self.db.raw_iterator();
        iter.seek(&self.prefix);
        let fold = Batch {
            n: &n,
            init: &init,
            add: &add,
            merge: &merge,
        };
        while iter.valid() {
            let Some(key) = iter.key() else { break };
            if key.strip_prefix(self.prefix.as_slice()).is_none() {
                break;
            }
            if let Some((k, v)) = (|| {
                let k = key.get(self.prefix.len()..).and_then(K::parse)?;
                let value = iter.value()?;
                let v = decode(value).map_err(drop).ok()?;
                Some((k, v))
            })() {
                rows.push((k, v));
                if rows.len() >= n {
                    acc = merge(acc, fold.apply(&rows));
                    rows.clear();
                }
            }
            iter.next();
        }
        if !rows.is_empty() {
            acc = merge(acc, fold.apply(&rows));
        }
        acc
    }
}
fn main() {
    black_box(Table::checkpoint as fn(&Table<K, V>, usize, Digest) -> Digest);
    black_box(std::ptr::drop_in_place::<std::io::Error> as unsafe fn(*mut std::io::Error));
}

struct Batch<'a, T, F, G> {
    n: &'a usize,
    init: &'a T,
    merge: &'a G,
    add: &'a F,
}
impl<T: Clone + Send + Sync, F, G> Batch<'_, T, F, G>
where
    F: Fn(&(K, V)) -> T + Sync,
    G: Fn(T, T) -> T + Sync,
{
    #[inline(never)]
    fn apply(&self, batch: &[(K, V)]) -> T {
        let Batch {
            n,
            init,
            add,
            merge,
        } = *self;
        let it = batch
            .par_iter()
            .with_min_len(*n >> 10)
            .fold(|| init.clone(), |a, b| merge(a, add(b)));
        let mut chunks = Vec::new();
        chunks.par_extend(it);
        chunks
            .into_iter()
            .fold(self.init.clone(), |a, b| merge(a, b))
    }
}
