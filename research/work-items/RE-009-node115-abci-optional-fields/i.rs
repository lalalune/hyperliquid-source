#![forbid(unsafe_code)]
// RE-009 #3923. Model the value passed to serialize_some, not the containing schema.
use rmp_serde::{
    encode::{Error, FallibleWriter},
    Serializer,
};
use serde::{Serialize, Serializer as _};
use std::hint::black_box;

#[derive(Clone, Copy)]
pub struct KeyI(pub u64, pub bool);

impl Serialize for KeyI {
    #[inline(always)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        (self.0, self.1).serialize(s)
    }
}

#[global_allocator]
static HEAP: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    black_box(
        <&mut Serializer<&mut FallibleWriter>>::serialize_some::<KeyI>
            as fn(_, _) -> Result<(), Error>,
    );
    // Another tuple writer and differently sized reserve users keep the
    // common helpers available without specializing all call arguments.
    let _ = black_box(rmp_serde::to_vec(&vec![([0u8; 20], [0u64; 20])]));
    let _ = black_box(rmp_serde::to_vec(&Some(KeyI(0, false))));
    black_box(Vec::<u64>::reserve as fn(_, usize));
    black_box(Vec::<[u64; 3]>::reserve as fn(_, usize));
}

#[test]
fn optional_pair() {
    #[derive(Serialize)]
    struct Field {
        i: Option<KeyI>,
    }

    for (n, wire) in [
        (0, vec![0]),
        (127, vec![127]),
        (128, vec![0xcc, 128]),
        (255, vec![0xcc, 255]),
        (256, vec![0xcd, 1, 0]),
        (65535, vec![0xcd, 255, 255]),
        (65536, vec![0xce, 0, 1, 0, 0]),
        (u32::MAX as u64, vec![0xce, 255, 255, 255, 255]),
        (1u64 << 32, vec![0xcf, 0, 0, 0, 1, 0, 0, 0, 0]),
        (u64::MAX, vec![0xcf, 255, 255, 255, 255, 255, 255, 255, 255]),
    ] {
        for (flag, tag) in [(false, 0xc2), (true, 0xc3)] {
            let row = Field {
                i: Some(KeyI(n, flag)),
            };
            let mut value = vec![0x92];
            value.extend(&wire);
            value.push(tag);
            assert_eq!(rmp_serde::to_vec(&row.i).unwrap(), value);
            assert_eq!(
                rmp_serde::to_vec(&row).unwrap(),
                [&[0x91][..], &value].concat()
            );
            assert_eq!(
                rmp_serde::to_vec_named(&row).unwrap(),
                [&[0x81, 0xa1, b'i'][..], &value].concat()
            );
        }
    }
    let empty = Field { i: None };
    assert_eq!(rmp_serde::to_vec(&empty).unwrap(), [0x91, 0xc0]);
    assert_eq!(
        rmp_serde::to_vec_named(&empty).unwrap(),
        [0x81, 0xa1, b'i', 0xc0]
    );
}
