//! A concrete caller in a different crate from the prefix reader.
#![forbid(unsafe_code)]

use bincode_fork::*;
use groups::{Group, Prefix, Weights};

pub struct Snapshot(pub Prefix, pub Weights);

impl Snapshot {
    #[inline(never)]
    fn read(d: &mut DecoderImpl<SliceReader, Configuration>) -> Result<Self, DecodeError> {
        Ok(Self(Prefix::read(d)?, Weights::decode(d)?))
    }
}

fn main() {
    use std::hint::black_box;
    groups::roots();
    black_box(groups::drain as *const ());
    black_box(<std::collections::btree_set::IntoIter<[u8; 20]> as Iterator>::next as *const ());
    black_box(std::ptr::drop_in_place::<Option<Group>> as *const ());
    black_box(Snapshot::read as *const ());
}

#[cfg(test)]
mod cases;
