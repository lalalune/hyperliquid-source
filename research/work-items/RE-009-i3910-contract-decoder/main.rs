#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use std::{hint::black_box, marker::PhantomData, sync::Arc};

use revm_bytecode::{
    primitives::{Bytes, B256},
    Bytecode,
};
use serde::Deserialize;

struct StoredCode(Bytecode);
impl<'de> Deserialize<'de> for StoredCode {
    #[inline(never)]
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let raw = Bytes::deserialize(d)?;
        Bytecode::new_raw_checked(raw)
            .map(Self)
            .map_err(serde::de::Error::custom)
    }
}
#[inline(never)]
fn contract_element(hash: &B256, code: &StoredCode) -> Vec<u8> {
    [hash.to_vec(), code.0.original_byte_slice().to_vec()].concat()
}
mod rowerror;
use rowerror::Error;
struct Table<K, V> {
    prefix: Vec<u8>,
    db: Arc<rocksdb::DB>,
    types: PhantomData<(K, V)>,
}
trait Key: Sized {
    fn parse(input: &[u8]) -> Option<Self>;
}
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
        .chunks_exact_mut(2)
        .zip(right.hash.chunks_exact(2))
    {
        let a = u16::from_be_bytes([x[0], x[1]]);
        let b = u16::from_be_bytes([y[0], y[1]]);
        x.copy_from_slice(&a.wrapping_add(b).to_be_bytes());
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
impl Table<B256, StoredCode> {
    #[inline(never)]
    fn checkpoint(&self, n: usize, init: Digest) -> Digest {
        self.scan(n, init, insert, combine)
    }
    fn scan<F, G>(&self, n: usize, init: Digest, add: F, merge: G) -> Digest
    where
        F: Fn(&(B256, StoredCode)) -> Digest + Sync,
        G: Fn(Digest, Digest) -> Digest + Sync,
    {
        let mut acc = Some(init.clone());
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
                let k = key.get(self.prefix.len()..).and_then(B256::parse)?;
                let value = iter.value()?;
                let v = decode(value).ok()?;
                Some((k, v))
            })() {
                rows.push((k, v));
                if rows.len() >= n {
                    acc = Some(merge(acc.take().unwrap(), fold.apply(&rows)));
                    rows.clear();
                }
            }
            iter.next();
        }
        if !rows.is_empty() {
            acc = Some(merge(acc.take().unwrap(), fold.apply(&rows)));
        }
        acc.unwrap()
    }
}
type Reader<'a> = rmp_serde::Deserializer<rmp_serde::decode::ReadRefReader<'a, [u8]>>;
fn main() {
    black_box(
        StoredCode::deserialize::<&'static mut Reader<'static>>
            as fn(&'static mut Reader<'static>) -> Result<StoredCode, rmp_serde::decode::Error>,
    );

    black_box(Table::checkpoint as fn(&Table<B256, StoredCode>, usize, Digest) -> Digest);
    black_box(std::ptr::drop_in_place::<std::io::Error> as unsafe fn(*mut std::io::Error));
}

struct Batch<'a, F, G> {
    n: &'a usize,
    init: &'a Digest,
    merge: &'a G,
    add: &'a F,
}
impl<F, G> Batch<'_, F, G>
where
    F: Fn(&(B256, StoredCode)) -> Digest + Sync,
    G: Fn(Digest, Digest) -> Digest + Sync,
{
    #[inline(never)]
    fn apply(&self, batch: &[(B256, StoredCode)]) -> Digest {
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
