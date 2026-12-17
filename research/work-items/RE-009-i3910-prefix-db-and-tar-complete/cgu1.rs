#![forbid(unsafe_code)]
#[global_allocator]
static ALLOC: jem_shim::JemallocAbi = jem_shim::JemallocAbi;

use ext::{wb_count, wb_create, wb_delete, wb_destroy};
use std::hint::black_box;
use std::sync::Arc;

pub struct RocksDb {
    pub pad: [u64; 6],
    pub handle: usize,
}
impl Drop for RocksDb {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!("rdb");
        }
        black_box(self.handle);
    }
}

#[repr(C)]
pub struct PrefixDb {
    pub prefix: Vec<u8>,
    pub db: Arc<RocksDb>,
}

#[repr(C)]
pub struct TypedDb {
    pub cache_pad: [u64; 4],
    pub inner: PrefixDb,
}

#[repr(C)]
pub struct EvmStorageKey {
    pub slot: [u64; 4],
    pub addr: [u8; 20],
}

#[inline(never)]
fn concat_vecs(parts: &[Vec<u8>]) -> Vec<u8> {
    if black_box(false) {
        panic!("pp");
    }
    black_box(parts);
    Vec::new()
}

pub struct RocksError {
    pub message: String,
}

#[inline(never)]
fn rocksdb_write_batch(db: usize, wb: WriteBatch) -> Result<(), RocksError> {
    if black_box(false) {
        panic!("rwb");
    }
    black_box((db, wb.0));
    if black_box(false) {
        Err(RocksError {
            message: black_box(String::new()),
        })
    } else {
        Ok(())
    }
}

struct WriteBatch(usize);
impl Drop for WriteBatch {
    fn drop(&mut self) {
        wb_destroy(self.0);
    }
}
impl WriteBatch {
    #[inline]
    fn delete(&mut self, key: &[u8]) {
        wb_delete(self.0, key.as_ptr(), key.len());
    }
    #[inline]
    fn is_empty(&self) -> bool {
        wb_count(self.0) == 0
    }
}

impl PrefixDb {
    #[inline(never)]
    pub fn encode_key_b256(&self, key: [u8; 32]) -> Vec<u8> {
        concat_vecs(&[self.prefix.clone(), key.to_vec()])
    }

    #[inline(never)]
    pub fn encode_key_storage_slot(&self, key: &EvmStorageKey) -> Vec<u8> {
        let mut buf = [0u8; 52];
        buf[0..20].copy_from_slice(&key.addr);
        buf[20..28].copy_from_slice(&key.slot[3].to_be_bytes());
        buf[28..36].copy_from_slice(&key.slot[2].to_be_bytes());
        buf[36..44].copy_from_slice(&key.slot[1].to_be_bytes());
        buf[44..52].copy_from_slice(&key.slot[0].to_be_bytes());
        concat_vecs(&[self.prefix.clone(), buf.to_vec()])
    }

    // Targets: 0x3d48680..0x3d486f9 (121 B) & 0x57c4870..0x57c48e9 (121 B)
    #[inline(never)]
    pub fn full_key_b256(&self, key: [u8; 32]) -> Vec<u8> {
        concat_vecs(&[self.encode_key_b256(key), Vec::new()])
    }
}

impl TypedDb {
    #[inline]
    fn batch_delete_slot(&self, wb: &mut WriteBatch, key: &EvmStorageKey) {
        let full = concat_vecs(&[self.inner.encode_key_storage_slot(key), Vec::new()]);
        wb.delete(&full);
    }

    // Target: 0x3d4c6a0..0x3d4c7ba (282 B) — TypedDb::delete_key_storage_slot
    #[inline(never)]
    pub fn delete_key_slot(&self, key: &EvmStorageKey) {
        let mut wb = WriteBatch(wb_create());
        self.batch_delete_slot(&mut wb, key);
        if !wb.is_empty() {
            let _ = rocksdb_write_batch(self.inner.db.handle, wb);
        }
    }
}

fn main() {
    let f1: fn(&PrefixDb, [u8; 32]) -> Vec<u8> = black_box(PrefixDb::full_key_b256);
    let f2: fn(&TypedDb, &EvmStorageKey) = black_box(TypedDb::delete_key_slot);
    let f3: fn(&PrefixDb, [u8; 32]) -> Vec<u8> = black_box(PrefixDb::encode_key_b256);
    let f4: fn(&PrefixDb, &EvmStorageKey) -> Vec<u8> = black_box(PrefixDb::encode_key_storage_slot);
    let _ = black_box(concat_vecs(black_box(&[Vec::new()])));
    let td = black_box(TypedDb {
        cache_pad: [0; 4],
        inner: PrefixDb {
            prefix: Vec::new(),
            db: Arc::new(RocksDb {
                pad: [0; 6],
                handle: 0,
            }),
        },
    });
    let sk = black_box(EvmStorageKey {
        slot: [0; 4],
        addr: [0; 20],
    });
    let _ = black_box(f1(&td.inner, black_box([0u8; 32])));
    f2(&td, &sk);
    let _ = black_box(f3(&td.inner, black_box([0u8; 32])));
    let _ = black_box(f4(&td.inner, &sk));
}
