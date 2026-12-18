// Compile-only retention for the account table.
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use alloy_primitives::Address;
use std::{hint::black_box, sync::Arc};

pub struct Db {
    pub path: String,
    pub name: String,
    pub rocks: Box<rocksdb::DB>,
}
pub struct Table {
    pub prefix: Vec<u8>,
    pub db: Arc<Db>,
}
impl Table {
    pub fn key(&self, k: Address) -> Vec<u8> {
        [self.prefix.clone(), k.as_slice().to_vec()].concat()
    }
    pub fn full_key(&self, k: Address) -> Vec<u8> {
        [self.key(k), Vec::new()].concat()
    }
}
pub struct Tables {
    pub index: Table,
    pub data: Table,
}
impl Tables {
    pub fn delete(&self, k: &Address) {
        let mut b = rocksdb::WriteBatch::default();
        let key = Address::new(std::array::from_fn(|i| k[i]));
        b.delete(self.data.full_key(key));
        if !b.is_empty() {
            if let Err(e) = self.data.db.rocks.write(b) {
                let _msg: String = e.into_string();
            }
        }
    }
}
fn main() {
    black_box(Table::key as fn(&Table, Address) -> Vec<u8>);
    black_box(Table::full_key as fn(&Table, Address) -> Vec<u8>);
    black_box(Tables::delete as fn(&Tables, &Address));
}
