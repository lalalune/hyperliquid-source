// MIT, compiler-only probe of the archive task with the retained row model.
#![allow(dead_code)]
#[global_allocator]
static ALLOC: adapter::Jemalloc = adapter::Jemalloc;
mod evm;
mod row;
use evm::*;
use row::*;
use std::future::Future;
use std::ptr::drop_in_place as drop;
use std::hint::black_box;
use std::sync::Arc;
use tokio::task::JoinHandle;
type Out = Result<BlockAndReceipts, ReaderError>;
include!("users.rs");

#[derive(Clone)]
struct Reader {
    prefix: Vec<u8>,
    store: Arc<usize>,
    kind: u8,
}
impl Reader {
    #[inline(never)]
    fn point(&self, height: u64) -> Out {
        let read: fn(&Self, u64) -> Out = black_box(sample);
        read(self, height)
    }
}
fn sample(reader: &Reader, height: u64) -> Out {
    let _ = black_box(reader);
    Err(ReaderError::InvalidHeight(height))
}
#[inline(never)]
fn spawn(reader: Reader, height: u64) -> JoinHandle<Out> {
    tokio::task::spawn_blocking(move || reader.point(height))
}
fn main() {
    black_box(JoinHandle::<Out>::poll as fn(_, _) -> _);
    #[cfg(worker)]
    black_box(spawn as fn(_, _) -> _);
    users();
}
