//! Asks for the one instance that the byte-sequence visitor 0x47eafa0 calls: the next element of a MessagePack
//! byte string, read as an `Action`.
use node115_alt_trading_action_deserialize::Action;
use rmp_serde::decode::Error;
use serde::de::{value::SeqDeserializer, SeqAccess};
use std::{hint::black_box, iter::Copied, slice::Iter};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

type Bytes<'a> = SeqDeserializer<Copied<Iter<'a, u8>>, Error>;

fn main() {
    black_box(<Bytes as SeqAccess>::next_element::<Action> as fn(_) -> _);
}
