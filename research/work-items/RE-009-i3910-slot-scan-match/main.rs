#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use alloy_primitives::{Address, U256};
use std::{hint::black_box, marker::PhantomData, sync::Arc};

use rows18::{rowerror::Error, Holder, SlotKey};
use std::mem::ManuallyDrop;
struct Table<K, V> {
    prefix: Vec<u8>,
    db: Arc<rocksdb::DB>,
    types: PhantomData<(K, V)>,
}
struct Scan<K, V> {
    rows: Vec<(K, Result<V, Holder>)>,
    status: Result<(), Error>,
}
trait Key: Sized {
    fn parse(input: &[u8]) -> Option<Self>;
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
                    rows18::append(&mut rows, (k, decode(value)));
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
fn main() {
    black_box(std::ptr::drop_in_place::<std::io::Error> as unsafe fn(*mut std::io::Error));
    black_box(
        Table::<SlotKey, U256>::scan as fn(&Table<SlotKey, U256>, &[u8]) -> Scan<SlotKey, U256>,
    );
    black_box(
        rocksdb::DBRawIterator::status
            as fn(&rocksdb::DBRawIterator<'static>) -> Result<(), rocksdb::Error>,
    );
}
