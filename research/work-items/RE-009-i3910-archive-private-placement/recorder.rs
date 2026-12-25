//! In-memory RocksDB API boundary, linked only by fixture tests.
use std::{cell::Cell, sync::Mutex};

pub type Pair = (Vec<u8>, Vec<u8>);
#[derive(Default)]
pub struct DB {
    pub writes: Mutex<Vec<Vec<Pair>>>,
    pub seek_keys: Mutex<Vec<Vec<u8>>>,
    pub keys: Vec<Vec<u8>>,
    pub fail: bool,
}
pub struct Error;
pub struct WriteBatch {
    entries: Vec<Pair>,
}

thread_local! {
    pub static CREATED:Cell<usize>=const{Cell::new(0)};
    pub static RELEASED:Cell<usize>=const{Cell::new(0)};
    pub static PUTS:Cell<usize>=const{Cell::new(0)};
}
impl Default for WriteBatch {
    fn default() -> Self {
        CREATED.set(CREATED.get() + 1);
        Self { entries: vec![] }
    }
}
impl WriteBatch {
    pub fn put(&mut self, k: impl AsRef<[u8]>, v: impl AsRef<[u8]>) {
        PUTS.set(PUTS.get() + 1);
        self.entries
            .push((k.as_ref().to_vec(), v.as_ref().to_vec()));
    }
}
impl Drop for WriteBatch {
    fn drop(&mut self) {
        RELEASED.set(RELEASED.get() + 1);
    }
}
impl DB {
    pub fn raw_iterator(&self) -> Raw<'_> {
        Raw { db: self, i: 0 }
    }
    pub fn write(&self, mut b: WriteBatch) -> Result<(), Error> {
        self.writes
            .lock()
            .unwrap()
            .push(std::mem::take(&mut b.entries));
        if self.fail {
            Err(Error)
        } else {
            Ok(())
        }
    }
}
pub struct Raw<'a> {
    db: &'a DB,
    i: usize,
}
impl Raw<'_> {
    pub fn seek(&mut self, key: Vec<u8>) {
        self.i = self.db.keys.partition_point(|v| v < &key);
        self.db.seek_keys.lock().unwrap().push(key);
    }
    pub fn valid(&self) -> bool {
        self.i < self.db.keys.len()
    }
    pub fn key(&self) -> Option<&[u8]> {
        self.db.keys.get(self.i).map(Vec::as_slice)
    }
    pub fn next(&mut self) {
        self.i += 1;
    }
}
