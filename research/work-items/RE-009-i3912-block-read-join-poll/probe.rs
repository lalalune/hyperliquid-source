//! MIT. Compile-only layout probe for the #115 block-read JoinHandle poll (0x2e4b3d0). See README.md.
#![allow(dead_code)]
use std::{future::Future, hint::black_box};
use tokio::task::JoinHandle;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
/// Layout stand-in for the block returned by the db/src/block_reader.rs blocking task: tags 0 and 1 of the
/// first word, 992-byte poll output. Field names and payload types are unknown.
pub struct Block {
    #[cfg(not(control))]
    pub first: Option<u64>,
    #[cfg(not(control))]
    pub rest: [u64; 122],
    #[cfg(control)]
    pub first: Option<u32>,
    #[cfg(control)]
    pub rest: [u64; 123],
}
/// Reader errors: tag 0 height and tag 1 limit (RE-011-i3922-receipt-block-read), tag 2 drops through the
/// first word of a boxed object, tag 3 owns a byte buffer (drop 0x2ded1b0). Types are stand-ins.
pub enum ReaderErr { Height(u64), Limit(u64), Other(Box<dyn std::error::Error + Send + Sync>), Msg(String) }
pub type Out = Result<Block, ReaderErr>;
const _: () = assert!(std::mem::size_of::<std::task::Poll<Result<Out, tokio::task::JoinError>>>() == 0x3e0);
fn main() {
    black_box(JoinHandle::<Out>::poll as fn(_, _) -> _);
}
