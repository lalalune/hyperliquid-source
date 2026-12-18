use serde::{Serialize, Serializer};
use std::hint::black_box;
#[derive(Serialize)]
struct UsdcNtlScaleSerde(f64, u64);
struct Scale(f64);
impl Serialize for Scale {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        UsdcNtlScaleSerde(self.0, 0).serialize(s)
    }
}
type Writer = rmp_serde::Serializer<Vec<u8>>;
fn main() {
    black_box(Scale::serialize::<&mut Writer> as *const ());
    black_box(<&mut Writer as Serializer>::serialize_u64 as *const ());
}

#[test]
fn payloads() {
    for bits in [
        0,
        1,
        1.0f64.to_bits(),
        (-0.0f64).to_bits(),
        u64::MAX,
        0x7ff8_0000_0000_1234,
    ] {
        let value = Scale(f64::from_bits(bits));
        let mut expected = vec![0x92, 0xcb];
        expected.extend_from_slice(&bits.to_be_bytes());
        expected.push(0);
        assert_eq!(rmp_serde::to_vec(&value).unwrap(), expected);
        assert_eq!(rmp_serde::to_vec_named(&value).unwrap(), expected);
        for cap in [0, 1, 2, 9, 10, 11, 12] {
            let mut s = Writer::new(Vec::with_capacity(cap));
            value.serialize(&mut s).unwrap();
            assert_eq!(s.into_inner(), expected);
        }
    }
}
