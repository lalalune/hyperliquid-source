//! Error layout shared by both roots. Offsets and sizes are read from the code; names are chosen here.
use std::collections::{BTreeMap, VecDeque};

pub type User = [u8; 20];
pub type Check = Result<(), Error>;
pub type Reply = Result<Resp, Error>;

/// 112 bytes. The owned variants keep the drop glue a call, as it is in the node (0x42320d0).
#[repr(u16)]
pub enum Error {
    Other([u128; 6]),
    Texts(Vec<String>) = 1,
    Table(BTreeMap<u64, String>) = 2,
    Boxed(Box<String>, String) = 3,
    Nested(Vec<Vec<String>>, String) = 4,
    Lists(BTreeMap<String, Vec<u64>>) = 5,
    Pairs(Vec<Box<String>>, BTreeMap<u32, u8>) = 6,
    Queue(VecDeque<String>) = 8,
    Tagged(Vec<(u8, String)>) = 20,
    Wide(Vec<(u16, u16, String, String)>) = 21,
    Short(BTreeMap<u16, Vec<String>>) = 22,
    Deep(Vec<Vec<Vec<String>>>) = 23,
    Trees(BTreeMap<u8, BTreeMap<u8, String>>) = 24,
    Counted(VecDeque<(String, u64)>) = 25,
    Three(String, String, String) = 26,
    Maybe(Vec<Option<Box<u64>>>) = 27,
    Both(BTreeMap<u32, (String, String)>) = 28,
    Forest(Vec<BTreeMap<u8, String>>) = 29,
    Rows(VecDeque<Vec<String>>) = 30,
    Mixed(Vec<String>, Vec<u8>, String) = 31,
    Number = 0xaf,
    Long = 0x158,
    Spot(u64) = 0x174,
    Last = 0x1a1,
}
#[repr(u8)]
pub enum Resp {
    Rows(Vec<Check>) = 0,
    Wide([u128; 7]) = 1,
    One(Check) = 4,
    Done = 0xe,
}
