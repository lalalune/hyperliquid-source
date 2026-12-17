#![forbid(unsafe_code)]
//! Instantiates the parameter reader for the argument types of the RPC methods.
#![allow(dead_code)]
#[path = "block_number.rs"]
pub mod node115_block_number_text;
mod block_read;
use block_read::BlockSelector as BlockNumberOrTag;
use rpc::{discard, erase, ParamSequence, Decode};
use std::hint::black_box;

#[derive(Clone, Copy)]
pub struct Index(u64);
/// Size, alignment and first field follow the copies in the target.
pub struct TransactionRequest { price: Option<u128>, rest: [u64; 53], owned: Vec<u8> }
impl Drop for TransactionRequest {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(&mut *self);
        if black_box(false) { panic!() }
    }
}
impl Decode for BlockNumberOrTag { fn value() -> Self { black_box(BlockNumberOrTag::Latest) } }
impl Decode for Index { fn value() -> Self { black_box(Index(1)) } }
impl Decode for TransactionRequest {
    fn value() -> Self { black_box(TransactionRequest { price: None, rest: [0; 53], owned: Vec::new() }) }
}

type Hold = fn(&mut ParamSequence<'static>);
#[inline(never)]
pub fn entry() {
    let readers: [Hold; 6] = [
        ParamSequence::hold::<[u8; 20]>, ParamSequence::hold::<[u8; 32]>, ParamSequence::hold::<bool>,
        ParamSequence::hold::<TransactionRequest>, ParamSequence::hold::<Index>, ParamSequence::hold::<BlockNumberOrTag>,
    ];
    for reader in readers { black_box(reader); }
    black_box(discard::<u8> as fn(std::io::Error, std::io::Error, u8));
    black_box(erase::<u8> as fn(std::io::Error, u8) -> Box<dyn std::error::Error>);
}
