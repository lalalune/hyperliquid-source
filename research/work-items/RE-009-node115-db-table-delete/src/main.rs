//! Storage table delete (one RocksDB write batch per key) compared with node 115 0x3d4c6a0.
//! Static analysis only: RocksDB symbols stay unresolved and the binary is never run. MIT.
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use alloy_primitives::{Address, U256};
use std::{hint::black_box, marker::PhantomData, sync::Arc};

pub trait Key: Sized { fn to_bytes(&self) -> Vec<u8>; }
pub struct SlotKey { pub slot: U256, pub address: Address }
impl Key for SlotKey {
    fn to_bytes(&self) -> Vec<u8> {
        let slot = self.slot.to_be_bytes::<32>();
        let mut out = [0u8; 52];
        out[..20].copy_from_slice(self.address.as_slice());
        out[20..].copy_from_slice(&slot);
        out.to_vec()
    }
}

pub struct Db { pub path: String, pub name: String, pub rocks: Box<rocksdb::DB> }
pub struct Table<K> { pub prefix: Vec<u8>, pub db: Arc<Db>, pub p: PhantomData<K> }
impl<K: Key> Table<K> {
    pub fn key(&self, k: &K) -> Vec<u8> { [self.prefix.clone(), k.to_bytes()].concat() }
    pub fn full_key(&self, k: &K) -> Vec<u8> { [self.key(k), Vec::new()].concat() }
}

/// Two tables side by side; delete goes through the second one.
pub struct Tables<K> { pub index: Table<K>, pub data: Table<K> }
impl<K: Key> Tables<K> {
    pub fn delete(&self, k: &K) {
        let mut b = rocksdb::WriteBatch::default();
        b.delete(self.data.full_key(k));
        if !b.is_empty() {
            if let Err(e) = self.data.db.rocks.write(b) {
                let _msg: String = e.into_string();
            }
        }
    }
}

fn main() {
    let db = Arc::new(Db { path: String::new(), name: String::new(), rocks: Box::new(rocksdb::DB::open_default("x").unwrap()) });
    let t = Tables::<SlotKey> {
        index: Table { prefix: vec![1], db: db.clone(), p: PhantomData },
        data: Table { prefix: vec![2], db, p: PhantomData },
    };
    let k = SlotKey { slot: U256::ZERO, address: Address::ZERO };
    // Other callers of the key builders, as in the node, keep them out of line.
    let g: fn(&Table<SlotKey>, &SlotKey) -> Vec<u8> = Table::key;
    black_box(black_box(g)(&t.index, &k));
    let h: fn(&Table<SlotKey>, &SlotKey) -> Vec<u8> = Table::full_key;
    black_box(black_box(h)(&t.index, &k));
    let f: fn(&Tables<SlotKey>, &SlotKey) = Tables::delete;
    black_box(f)(black_box(&t), black_box(&k));
}
