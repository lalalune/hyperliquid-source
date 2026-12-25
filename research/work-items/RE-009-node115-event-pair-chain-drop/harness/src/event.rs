//! Payload of one exchange event, moved in pairs. Only sizes, offsets and drop glue are meaningful.
use std::collections::BTreeMap;
use std::hint::black_box;
use std::iter::Chain;
use std::option::IntoIter;
use std::ptr::drop_in_place;

#[repr(C)]
pub struct Texts {
    a: String,
    x: u64,
    b: String,
    y: u64,
    c: String,
    d: String,
    rest: [u64; 5],
}

#[repr(C)]
pub struct Tables {
    a: String,
    b: String,
    x: u64,
    left: BTreeMap<u64, u64>,
    right: BTreeMap<u64, u64>,
}

pub enum Payload {
    Texts(Texts),
    Empty,
    Tables(Tables),
    Other(u64),
}

const _: () = assert!(size_of::<Payload>() == 0x98);

/// Two optional payloads in a row, as `a.into_iter().chain(b)` makes them.
pub type Pair = Chain<IntoIter<Payload>, IntoIter<Payload>>;

/// Users of the drop glue in this unit. The second users of the two structs keep their glue apart until ThinLTO.
#[inline(never)]
pub fn keep() {
    black_box(drop_in_place::<Pair> as unsafe fn(_));
    black_box(drop_in_place::<Texts> as unsafe fn(_));
    black_box(drop_in_place::<Tables> as unsafe fn(_));
    black_box(drop_in_place::<BTreeMap<u64, u64>> as unsafe fn(_));
}
