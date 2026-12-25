//! MIT. Compile-only point-reader task and error propagation, for node #115.
#![allow(dead_code)]
use std::{
    future::Future,
    hint::black_box as keep,
    net::IpAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};
use tokio::task::{JoinError, JoinHandle};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[path = "base/src/lu.rs"]
mod lu;
#[path = "db/src/block_reader.rs"]
mod block_reader;

// Layout controls. The block contents and database are outside the three functions.
#[derive(Clone)]
pub struct BlockReader {
    prefix: Vec<u8>,
    db: Arc<Database>,
    kind: u8,
}
use external::Database;

pub struct Block {
    first: Option<u64>,
    other: [u64; 119],
    values: Vec<u8>,
}
pub enum ReaderError {
    InvalidHeight(u64),
    DailyLimit(u64),
    Join(anyhow::Error),
    RocksDb(String),
    Decode(String),
}
pub struct InvalidBlockHeight(u64);
type Item = Result<Block, ReaderError>;

impl BlockReader {
    #[inline(never)]
    fn block(&self, height: u64) -> Result<Block, InvalidBlockHeight> {
        keep(&self);
        keep(None).ok_or(InvalidBlockHeight(height))
    }
}

// Keep two poll sites for code generation. Neither the probe nor the future is run.
#[inline(never)]
fn drive<F: Future>(f: Pin<&mut F>, cx: &mut Context<'_>) -> Poll<F::Output> {
    f.poll(cx)
}
#[inline(never)]
fn retain<F: Future<Output = Item>>(f: F) {
    let mut f = std::pin::pin!(f);
    let mut cx = Context::from_waker(std::task::Waker::noop());
    drop(keep(f.as_mut().poll(&mut cx)));
    drop(keep(drive(f.as_mut(), &mut cx)));
}

#[inline(never)]
fn point(reader: BlockReader, height: u64, ctx: IpAddr) {
    retain(block_reader::block(reader, height, ctx));
}

fn main() {
    keep(external::hold as fn(_));
    keep(std::ptr::drop_in_place::<Option<std::backtrace::Backtrace>>
        as unsafe fn(*mut Option<std::backtrace::Backtrace>));
    keep(anyhow::Error::new::<std::io::Error> as fn(_) -> _);
    keep(anyhow::Error::new::<std::fmt::Error> as fn(_) -> _);
    keep(anyhow::Error::new::<std::num::ParseIntError> as fn(_) -> _);
    keep(anyhow::Error::new::<std::num::TryFromIntError> as fn(_) -> _);
    keep(anyhow::Error::new::<std::net::AddrParseError> as fn(_) -> _);
    keep(point as fn(_, _, _));
    keep(JoinHandle::<Item>::poll as fn(_, _) -> _);
    keep(lu::join_error as fn(_, _) -> _);
    keep(lu::diagnostic as fn(_) -> _);
    keep(std::mem::drop as fn(std::backtrace::Backtrace));
    keep(anyhow::Error::msg::<String> as fn(_) -> _);
    keep(anyhow::Error::msg::<&'static str> as fn(_) -> _);
    keep(std::ptr::drop_in_place::<std::io::Error> as unsafe fn(*mut std::io::Error));
    keep(std::ptr::drop_in_place::<BlockReader> as unsafe fn(*mut BlockReader));
}
const _: () = assert!(size_of::<Poll<Result<Item, JoinError>>>() == 992);
const _: () = assert!(size_of::<BlockReader>() == 40);

// Force out-of-line shims. Their placement among codegen units affects LLVM's
// argument promotion and whether the Pending path drops a temporary.
#[cfg(not(private_io))]
mod kept {
    use super::*;

    #[used]
    pub static IO: unsafe fn(*mut std::io::Error) = std::ptr::drop_in_place;
    #[cfg(not(short_poll))]
    #[used]
    static D: unsafe fn(*mut Result<(), JoinError>) = std::ptr::drop_in_place;
    #[cfg(short_poll)]
    #[used]
    static D: unsafe fn(*mut JoinError) = std::ptr::drop_in_place;
}
