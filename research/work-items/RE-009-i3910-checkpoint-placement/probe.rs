//! RE-009 #3910. One instantiation of both slot paths and three checkpoint folds.
//! Adapted from the MIT slot-scan-match, checkpoint-scans and checkpoint-folds probes.
//! Only the separate unit tests run. The binder stubs cannot operate a database.
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use std::{hint::black_box, marker::PhantomData, sync::Arc};

use revm_bytecode::primitives::{Address, B256, U256};
use rows::{rowerror::Error, Holder};
use rows::{Account, SlotKey, StoredCode};
use std::mem::ManuallyDrop;
struct Table<K, V> {
    prefix: Vec<u8>,
    db: Arc<rocksdb::DB>,
    types: PhantomData<(K, V)>,
}
trait Key: Sized {
    fn parse(input: &[u8]) -> Option<Self>;
}
impl Key for Address {
    fn parse(input: &[u8]) -> Option<Self> {
        (input.len() == 20).then(|| Self::from_slice(input))
    }
}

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
fn decode<V: serde::de::DeserializeOwned>(input: &[u8]) -> Result<V, Holder> {
    from_rmp(input).map_err(|e| {
        Holder(ManuallyDrop::new(Error::Owned4(
            format!("{e}: {}", base64::encode(input)).into_bytes(),
        )))
    })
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
fn account_insert((k, v): &(Address, Account)) -> Digest {
    let raw = account_element(k, v);
    let mut h = Digest {
        hash: [0; 2048],
        count: 1,
        bytes: raw.len() as u64,
    };
    blake3_xof(&raw, &mut h.hash);
    h
}

#[inline(never)]
fn element(k: &SlotKey, v: &U256) -> Vec<u8> {
    let mut key = [0; 52];
    key[..20].copy_from_slice(k.address.as_slice());
    key[20..].copy_from_slice(&k.slot.to_be_bytes::<32>());
    let mut val = v.as_le_slice().to_vec();
    val.reverse();
    [key.to_vec(), val].concat()
}
fn slot_insert((k, v): &(SlotKey, U256)) -> Digest {
    let raw = element(k, v);
    let mut h = Digest {
        hash: [0; 2048],
        count: 1,
        bytes: raw.len() as u64,
    };
    blake3_xof(&raw, &mut h.hash);
    h
}

#[inline(never)]
fn contract_element(hash: &B256, code: &StoredCode) -> Vec<u8> {
    [hash.to_vec(), code.0.original_byte_slice().to_vec()].concat()
}
fn contract_insert((k, v): &(B256, StoredCode)) -> Digest {
    let raw = contract_element(k, v);
    let mut h = Digest {
        hash: [0; 2048],
        count: 1,
        bytes: raw.len() as u64,
    };
    blake3_xof(&raw, &mut h.hash);
    h
}

macro_rules! checkpoint {
    ($key:ty,$value:ty,$mapper:ident) => {
        impl Table<$key, $value> {
            #[inline(never)]
            fn checkpoint(&self, n: usize, init: Digest) -> Digest {
                self.scan_batch(n, init, $mapper, combine, combine_lane)
            }
        }
    };
}
checkpoint!(SlotKey, U256, slot_insert);
checkpoint!(Address, Account, account_insert);
checkpoint!(B256, StoredCode, contract_insert);
impl<K: Key + Sync, V: serde::de::DeserializeOwned + Sync> Table<K, V> {
    fn scan_batch<T: Clone + Send + Sync, F, G, H>(
        &self,
        n: usize,
        init: T,
        add: F,
        merge: G,
        lane_merge: H,
    ) -> T
    where
        F: Fn(&(K, V)) -> T + Sync,
        G: Fn(T, T) -> T + Sync,
        H: Fn(T, T) -> T + Sync,
    {
        let mut acc = init.clone();
        let mut rows = Vec::with_capacity(n);
        let mut iter = self.db.raw_iterator();
        iter.seek(&self.prefix);
        let fold = Batch {
            n: &n,
            init: &init,
            add: &add,
            merge: &lane_merge,
        };
        while iter.valid() {
            let Some(key) = iter.key() else { break };
            if key.strip_prefix(self.prefix.as_slice()).is_none() {
                break;
            }
            if let Some((k, v)) = (|| {
                let k = key.get(self.prefix.len()..).and_then(K::parse)?;
                let value = iter.value()?;
                #[cfg(release_wrapper)]
                let v = decode(value).map_err(drop).ok()?;
                #[cfg(not(release_wrapper))]
                let v = decode(value).map_err(release).ok()?;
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
const _: () = {
    use std::mem::size_of;
    assert!(size_of::<Digest>() == 0x810);
    assert!(size_of::<rows::Row>() == 96);
    assert!(size_of::<(SlotKey, U256)>() == 88);
    assert!(size_of::<(Address, Account)>() == 96);
    assert!(size_of::<(B256, StoredCode)>() == 40);
};

fn main() {
    black_box(
        Table::<SlotKey, U256>::checkpoint as fn(&Table<SlotKey, U256>, usize, Digest) -> Digest,
    );
    black_box(
        Table::<Address, Account>::checkpoint
            as fn(&Table<Address, Account>, usize, Digest) -> Digest,
    );
    black_box(
        Table::<B256, StoredCode>::checkpoint
            as fn(&Table<B256, StoredCode>, usize, Digest) -> Digest,
    );
    keep();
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
    G: Fn(T, T) -> T + Sync,
{
    #[inline(never)]
    fn apply<K: Sync, V: Sync>(&self, batch: &[(K, V)]) -> T
    where
        F: Fn(&(K, V)) -> T + Sync,
    {
        let Batch {
            n,
            init,
            add,
            merge,
        } = *self;
        let min = *n >> 10;
        let chunks = {
            let mut v = Vec::new();
            v.par_extend(
                batch
                    .par_iter()
                    .with_min_len(min)
                    .fold(|| init.clone(), |a, b| merge(a, add(b))),
            );
            v
        };
        chunks.into_iter().fold(init.clone(), merge)
    }
}
#[inline(always)]
fn combine_lane(mut left: Digest, right: Digest) -> Digest {
    left.count = sat(right.count, left.count);
    left.bytes = sat(left.bytes, right.bytes);
    // The serial batch fold keeps a second copy after reading both counters.
    // The outer scan reads the incoming lanes by reference in combine.
    let lanes = right;
    for (x, y) in left
        .hash
        .as_chunks_mut::<2>()
        .0
        .iter_mut()
        .zip(lanes.hash.as_chunks::<2>().0)
    {
        *x = u16::from_be_bytes(*x)
            .wrapping_add(u16::from_be_bytes(*y))
            .to_be_bytes();
    }
    left
}

#[allow(dead_code)]
struct Scan<K, V> {
    rows: Vec<(K, Result<V, Holder>)>,
    status: Result<(), Error>,
}
impl Table<SlotKey, U256> {
    fn scan(&self, sub: &[u8]) -> Scan<SlotKey, U256> {
        let prefix = [self.prefix.as_slice(), sub].concat();
        let mut rows = Vec::new();
        let mut iter = self.db.raw_iterator();
        iter.seek(&prefix);
        while iter.valid() {
            let Some(key) = iter.key() else { break };
            if key.strip_prefix(prefix.as_slice()).is_none() {
                break;
            }

            if let Some(k) = key.get(self.prefix.len()..).and_then(SlotKey::parse) {
                if let Some(value) = iter.value() {
                    rows::append(&mut rows, (k, decode(value)));
                }
            }
            iter.next();
        }
        Scan {
            rows,
            status: iter.status().map_err(|e| Error::Owned3(e.into_string())),
        }
    }
}
fn keep() {
    type Row = (SlotKey, Result<U256, Holder>);
    black_box(std::ptr::drop_in_place::<[Row]> as unsafe fn(*mut [Row]));
    black_box(std::ptr::drop_in_place::<Row> as unsafe fn(*mut Row));
    black_box(std::ptr::drop_in_place::<std::io::Error> as unsafe fn(*mut std::io::Error));
    black_box(
        Table::<SlotKey, U256>::scan as fn(&Table<SlotKey, U256>, &[u8]) -> Scan<SlotKey, U256>,
    );
    black_box(
        rocksdb::DBRawIterator::status
            as fn(&rocksdb::DBRawIterator<'static>) -> Result<(), rocksdb::Error>,
    );
}

#[inline(always)]
fn release(mut held: Holder) {
    // Only the checkpoint path discards an error immediately. Move it out
    // before suppressing the wrapper's destructor. Plain0 owns no storage.
    let e = std::mem::replace(&mut held.0, ManuallyDrop::new(Error::Plain0));
    std::mem::forget(held);
    drop(ManuallyDrop::into_inner(e));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn digest() -> Digest {
        Digest {
            hash: [0; 2048],
            count: 0,
            bytes: 0,
        }
    }

    #[test]
    fn both_merges_saturate_counters_and_wrap_big_endian_lanes() {
        let mut a = digest();
        a.count = u64::MAX;
        a.bytes = u64::MAX - 2;
        a.hash[..4].copy_from_slice(&[255, 255, 0, 255]);
        let mut b = digest();
        b.count = 1;
        b.bytes = 3;
        b.hash[..4].copy_from_slice(&[0, 2, 0, 1]);
        for merge in [combine, combine_lane] {
            let sum = merge(a.clone(), b.clone());
            assert_eq!((sum.count, sum.bytes), (u64::MAX, u64::MAX));
            assert_eq!(sum.hash[..4], [0, 1, 1, 0]);
            assert!(sum.hash[4..].iter().all(|&x| x == 0));
        }
    }

    #[test]
    fn rejected_rows_and_original_code_length() {
        let err = decode::<Account>(&[0xc1]).err().unwrap();
        assert!(matches!(&*err.0, Error::Owned4(bytes) if !bytes.is_empty()));
        release(err);
        assert!(decode::<U256>(&[]).is_err());
        assert!(decode::<StoredCode>(&[0xc4, 2, 0x7f]).is_err());
        let code = decode::<StoredCode>(&[0xc4, 1, 0x7f]).ok().unwrap();
        let k = B256::repeat_byte(4);
        assert_eq!(
            contract_element(&k, &code),
            [k.as_slice(), &[0x7f]].concat()
        );
        let addr = Address::repeat_byte(3);
        let account = decode::<Account>(&[0x80]).ok().unwrap();
        assert_eq!(account_element(&addr, &account).len(), 20 + 72);
        assert!(<B256 as Key>::parse(&[0; 33]).is_none());
        assert!(<Address as Key>::parse(&[0; 19]).is_none());
    }

    #[test]
    fn slot_rows_preserve_key_order_and_partition_independence() {
        let make = || {
            let key = SlotKey::parse(&(0..52).collect::<Vec<_>>()).unwrap();
            (key, U256::from(256))
        };
        let (k, v) = make();
        let mut want: Vec<_> = (0..52).collect();
        want.extend([0; 30]);
        want.extend([1, 0]);
        assert_eq!(element(&k, &v), want);
        for size in [0, 51, 53] {
            assert!(SlotKey::parse(&vec![0; size]).is_none());
        }
        let init = digest();
        let mut ref_hash = [0; 2048];
        blake3_xof(&want, &mut ref_hash);
        for (n, count) in [(0, 0), (1, 1), (1024, 9), (2048, 19), (1_000_000, 1025)] {
            let rows = (0..count).map(|_| make()).collect::<Vec<_>>();
            let batch = Batch {
                n: &n,
                init: &init,
                add: &slot_insert,
                merge: &combine_lane,
            };
            let got = batch.apply(&rows);
            assert_eq!((got.count, got.bytes), (count, 84 * count));
            for (result, word) in got
                .hash
                .as_chunks::<2>()
                .0
                .iter()
                .zip(ref_hash.as_chunks::<2>().0)
            {
                assert_eq!(
                    u16::from_be_bytes(*result),
                    u16::from_be_bytes(*word).wrapping_mul(count as u16)
                );
            }
        }
    }
}
