// MIT. RE-011 #3918. Model the out-of-line serialize_bytes call.
use serde::Serializer;
use std::hint::black_box;
type Pack<W> = rmp_serde::Serializer<W>;
type Status = Result<(), rmp_serde::encode::Error>;

#[inline(never)]
pub fn binary<W: std::io::Write>(s: &mut Pack<W>, bytes: &[u8]) -> Status {
    s.serialize_bytes(bytes)
}

#[no_mangle]
#[inline(never)]
pub fn fixed(b: &[u8; WIDTH], s: &mut Pack<&mut Vec<u8>>) -> Status {
    if s.is_human_readable() {
        let mut hex = const_hex::Buffer::<WIDTH, true>::new();
        s.serialize_str(hex.format(b))
    } else {
        binary(s, b)
    }
}
fn main() {
    let mut v = Vec::new();
    let b = black_box([1; WIDTH]);
    let mut s = Pack::new(&mut v);
    black_box(fixed)(&b, &mut s).unwrap();
    black_box(binary::<&mut Vec<u8>>)(&mut s, black_box(&b)).unwrap();
}

#[test]
fn borrowed_frame() {
    let data = std::array::from_fn(|i| 255 - i as u8);
    let mut bytes = Vec::with_capacity(1);
    fixed(&data, &mut Pack::new(&mut bytes)).unwrap();
    let header: &[u8] = if WIDTH == 256 {
        &[0xc5, 1, 0]
    } else {
        &[0xc4, data.len() as u8]
    };
    assert_eq!(bytes, [header, &data].concat());
    assert!(binary(&mut Pack::new(&mut [0u8; 1][..]), &data).is_err());
}
