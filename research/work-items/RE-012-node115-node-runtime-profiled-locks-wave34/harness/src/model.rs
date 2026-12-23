//! Protected data. Only sizes, offsets and ownership used by a reader or writer are modeled.
use crate::tracker::Tracker;
use std::{hint::black_box, net::Ipv4Addr};

/// 0x68-byte state that begins with an owned byte buffer.
#[repr(C)]
pub struct Buffered {
    pub bytes: Vec<u8>,
    pub opaque: [u64; 10],
}
/// 0x68-byte state compared as a whole: one four-word member and three three-word members.
#[derive(PartialEq)]
#[repr(C)]
pub struct Fourfold {
    pub first: Four,
    pub a: Three,
    pub b: Three,
    pub c: Three,
}
macro_rules! member {
    ($($name:ident $n:literal;)*) => {$(
        pub struct $name(pub [u64; $n]);
        impl PartialEq for $name {
            #[inline(never)]
            fn eq(&self, other: &Self) -> bool {
                assert!(black_box(self.0[0]) != 1);
                black_box(other);
                black_box(false)
            }
        }
    )*};
}
member! { Four 4; Three 3; }

/// Watched address list, 0x80 bytes with its tracker.
#[repr(C)]
pub struct Listed {
    pub ips: Vec<Ipv4Addr>,
    pub opaque: [u64; 7],
}
pub type WatchedList = Tracker<Listed>;
/// Watched address filter, 0x68 bytes with its tracker.
pub type WatchedFilter = Tracker<sampler::Filter>;

/// Configuration of which one flag is read.
#[repr(C)]
pub struct Config {
    pub opaque: [u8; 0xb9a],
    pub flag: bool,
}

/// 0x78-byte row whose cleanup is large enough to stay out of line.
pub struct Row {
    pub parts: [String; 4],
    pub rest: [u64; 3],
}
/// Queue map of 0x38 bytes pruned with a predicate that borrows one captured reference.
#[inline(never)]
pub fn retain(map: &mut [u64; 7], keep: &mut &[u8; 20]) {
    assert!(black_box((map, keep)).0[0] != 3);
}
