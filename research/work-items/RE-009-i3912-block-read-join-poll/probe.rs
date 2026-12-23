//! MIT. Compile-only layout probes for two #115 JoinHandle polls (0x2e4b3d0, 0x2e4b110). See README.md.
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
/// Layout stand-in for the node/src/evm_kvs.rs task output polled at 0x2e4b110: one-byte tag with 69 values
/// (JoinError 0x45, Pending 0x46), 72 bytes, owned payload. Variant names and payloads are unknown.
pub enum Kv {
    V0(String, [u64; 5]),
    #[cfg(not(control))]
    V1([u8; 71]),
    #[cfg(control)]
    V1([u64; 8]),
    V2, V3, V4, V5, V6, V7, V8, V9, V10, V11, V12, V13, V14, V15, V16, V17, V18, V19, V20, V21, V22, V23, V24, V25, V26, V27, V28, V29, V30, V31, V32, V33, V34, V35, V36, V37, V38, V39, V40, V41, V42, V43, V44, V45, V46, V47, V48, V49, V50, V51, V52, V53, V54, V55, V56, V57, V58, V59, V60, V61, V62, V63, V64, V65, V66, V67, V68,
}
const _: () = assert!(std::mem::size_of::<std::task::Poll<Result<Kv, tokio::task::JoinError>>>() == 0x48);
fn main() {
    black_box(JoinHandle::<Out>::poll as fn(_, _) -> _);
    black_box(JoinHandle::<Kv>::poll as fn(_, _) -> _);
}
