//! Upstream crate: the table's database handle and the file part of the writer. Independently authored stand-ins.
use std::{hint::black_box, sync::Arc};

pub struct Db(pub Vec<u64>);
impl Drop for Db {
    #[inline(never)]
    fn drop(&mut self) { black_box(&self.0); }
}
#[inline(never)]
pub fn open() -> Arc<Db> { Arc::new(Db(black_box(vec![1]))) }
#[inline(never)]
pub fn release(a: Arc<Db>) { drop(black_box(a)) }

/// Buffer whose drop may panic, so the writer frees its other fields in a landing pad.
pub struct Buffer { pub bytes: Vec<u8>, pub rest: [u64; 3] }
impl Drop for Buffer {
    #[inline(never)]
    fn drop(&mut self) { if black_box(self.rest[0]) == 7 { panic!("buffer") } }
}
pub fn close(b: Buffer) -> usize { let n = b.bytes.len(); drop(b); n }
