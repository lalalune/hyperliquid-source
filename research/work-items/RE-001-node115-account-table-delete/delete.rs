//! RE-001 #3929. Adapted from RE-009-node115-db-table-delete (MIT) for account 0x3d4c310.
//! Static analysis only: RocksDB symbols stay unresolved and the binary is never run. MIT.
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use alloy_primitives::Address;
use std::{hint::black_box, marker::PhantomData, sync::Arc};

pub trait Key: Sized {
    fn to_bytes(&self) -> Vec<u8>;
}
impl Key for Address {
    fn to_bytes(&self) -> Vec<u8> {
        self.as_slice().to_vec()
    }
}
pub struct Db {
    pub path: String,
    pub name: String,
    pub rocks: Box<rocksdb::DB>,
}
pub struct Table<K> {
    pub prefix: Vec<u8>,
    pub db: Arc<Db>,
    pub p: PhantomData<K>,
}
#[inline(never)]
fn key(t: &Table<Address>, k: &Address) -> Vec<u8> {
    [t.prefix.clone(), k.to_bytes()].concat()
}
impl Table<Address> {
    pub fn full_key(&self, k: &Address) -> Vec<u8> {
        [key(self, k), Vec::new()].concat()
    }
}

/// Two tables side by side; delete goes through the second one.
pub struct Tables<K> {
    pub index: Table<K>,
    pub data: Table<K>,
}
impl Tables<Address> {
    pub fn delete(&self, k: &Address) {
        let mut b = rocksdb::WriteBatch::default();
        let addr = Address::new(std::array::from_fn(|i| k[i]));
        b.delete(self.data.full_key(&addr));
        if !b.is_empty() {
            if let Err(e) = self.data.db.rocks.write(b) {
                let _msg: String = e.into_string();
            }
        }
    }
}

fn main() {
    let db = Arc::new(Db {
        path: String::new(),
        name: String::new(),
        rocks: Box::new(rocksdb::DB::open_default("x").unwrap()),
    });
    let t = Tables::<Address> {
        index: Table {
            prefix: vec![1],
            db: db.clone(),
            p: PhantomData,
        },
        data: Table {
            prefix: vec![2],
            db,
            p: PhantomData,
        },
    };
    let k = Address::ZERO;
    // Other callers of the key builders, as in the node, keep them out of line.
    let g: fn(&Table<Address>, &Address) -> Vec<u8> = key;
    black_box(black_box(g)(&t.index, &k));
    let h: fn(&Table<Address>, &Address) -> Vec<u8> = Table::full_key;
    black_box(black_box(h)(&t.index, &k));
    let f: fn(&Tables<Address>, &Address) = Tables::delete;
    black_box(f)(black_box(&t), black_box(&k));
}
