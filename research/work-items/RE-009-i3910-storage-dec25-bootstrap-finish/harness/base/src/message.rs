// MIT.
use crate::Pair;

/// Message that the caller hands over, 0x80 bytes, three kinds.
pub enum Message {
    Lists(Vec<[u64; 9]>, u64, Vec<[u64; 9]>),
    Pair(Pair),
    Large(Box<[u64; 774]>),
}
const _: () = assert!(size_of::<Message>() == 0x80);
