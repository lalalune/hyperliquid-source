// MIT. Independent layout witness; original node tuple types are unknown.
use std::hint::black_box;
#[derive(Debug, PartialEq, serde::Deserialize)]
#[repr(u64)]
enum Four { A, B, C, D }
type Witness = ([u64; 5], Four);
#[inline(never)]
fn decode(b: &[u8]) -> Result<Witness, rmp_serde::decode::Error> { rmp_serde::from_slice(b) }
fn main() {
 let classes: [u32; 12] = [0,0x80000000,1,0x007fffff,0x00800000,0x3f800000,0x7f7fffff,0xff7fffff,0x7f800000,0xff800000,0x7fc00001,0x7f800001];
 for bits in classes {
  let mut input=vec![0xca]; input.extend_from_slice(&bits.to_be_bytes());
  let error=decode(black_box(&input)).unwrap_err().to_string();
  assert!(error.starts_with("invalid type: floating point `"), "{error}");
  assert!(error.ends_with("expected a tuple of size 2"), "{error}");
  let mut wide=vec![0xcb];wide.extend_from_slice(&(f32::from_bits(bits) as f64).to_bits().to_be_bytes());
  assert_eq!(error,decode(black_box(&wide)).unwrap_err().to_string());
  for len in 0..5 { assert!(decode(&input[..len]).is_err()); }
 }
 assert_eq!(decode(&[0x92,0x95,0,0,0,0,0,0]).unwrap(),([0;5],Four::A));
 assert_eq!(decode(&[0x92,0x95,0,0,0,0,0,3]).unwrap(),([0;5],Four::D));
 for bad in [&[0x91,0x95,0,0,0,0,0][..], &[0x92,0x95,0,0,0,0,0,4], &[0x93,0x95,0,0,0,0,0,0,0]] {assert!(decode(bad).is_err());}
 println!("PASS 12 f32 classes; widening-equivalent errors; 60 truncation controls; 2 valid tuples; 3 malformed tuples");
}
