// MIT. A layout witness, not a claim about the node's original tuple types.
use std::hint::black_box;
#[derive(Debug,PartialEq,serde::Deserialize)]
#[repr(u64)]
enum Four { A, B, C, D }
type Witness = ([u64;5], Four);
#[inline(never)]
fn decode(bytes: &[u8]) -> Result<Witness,rmp_serde::decode::Error> {
    rmp_serde::from_slice(bytes)
}
fn main() {
    for bits in [0,1,0x8000000000000000,0x7ff0000000000000,0xfff0000000000000,0x7ff8000000000001,0x7fefffffffffffff] {
        let mut bytes=vec![0xcb]; bytes.extend_from_slice(&u64::to_be_bytes(bits));
        let error=decode(black_box(&bytes)).unwrap_err().to_string();
        assert!(error.starts_with("invalid type: floating point `"), "{error}");
        assert!(error.ends_with("expected a tuple of size 2"), "{error}");
    }
    assert_eq!(decode(&[0x92,0x95,0,0,0,0,0,0]).unwrap(),([0;5],Four::A));
    assert_eq!(decode(&[0x92,0x95,0,0,0,0,0,3]).unwrap(),([0;5],Four::D));
    for bad in [&[0xcb][..], &[0x91,0x95,0,0,0,0,0][..], &[0x93,0x95,0,0,0,0,0,0xc0,0][..]] {
        assert!(decode(bad).is_err());
    }
    println!("PASS: 7 f64 classes, A/D tuple positives, truncation/tuple-length negatives");
}
