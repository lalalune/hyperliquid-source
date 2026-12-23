//! Protected data and results. Only sizes, offsets and ownership used by a reader are modeled.
use std::{collections::BTreeMap, hint::black_box, sync::Arc};

/// 0x470-byte state: the chain box sits at +0x450.
#[repr(C)]
pub struct State {
    pub opaque: [u64; 138],
    pub chain: Box<Chain>,
    pub tail: [u64; 3],
}
#[repr(C)]
pub struct Chain {
    pub head: [u64; 5],
    pub count: u64,
    pub rest: [u64; 4],
}
/// 0x40-byte state with a counter, a time and a second counter at +0x38.
#[repr(C)]
pub struct Clocked {
    pub count: u64,
    pub time: f64,
    pub opaque: [u64; 5],
    pub last: u64,
}
/// 0x68-byte state holding an ordered map at +0x38.
#[repr(C)]
pub struct Mapped {
    pub opaque: [u64; 7],
    pub map: BTreeMap<u32, [u64; 2]>,
    pub tail: [u64; 3],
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

/// Owned 40-byte snapshot: shared part, optional buffer and one word.
pub struct Snapshot {
    pub shared: Arc<sampler::Owned<4>>,
    pub buffer: Option<Vec<u8>>,
    pub word: u64,
}
/// Owned 48-byte reply: two vectors of 0x38-byte rows that each own one string.
pub struct Tables {
    pub first: Vec<Row>,
    pub second: Vec<Row>,
}
pub struct Row {
    pub name: String,
    pub rest: [u64; 4],
}

#[inline(always)]
fn any<T, A>(a: A) -> T {
    black_box(a);
    assert!(black_box(true));
    black_box(None).unwrap()
}
#[inline(never)]
pub fn home_gate(a: &u64, b: &u64, c: &Chain) {
    assert!(black_box((a, b, c)).0 != &9);
}
#[inline(never)]
pub fn check(a: &u64, b: &Box<Chain>) {
    black_box((a, b));
    assert!(black_box(true));
}
#[inline(never)]
pub fn cached(state: &[u64; 5]) -> Snapshot {
    any(state)
}
#[inline(never)]
pub fn tables(chain: &Chain, all: bool) -> Tables {
    any((chain, all))
}
