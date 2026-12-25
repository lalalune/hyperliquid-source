type Rates = (f64, f64, f64, f64);
#[no_mangle]
pub fn borrowed(
    s: &mut rmp_serde::Serializer<&mut rmp_serde::encode::FallibleWriter>,
    name: &'static str,
    rates: &Rates,
) -> Result<(), rmp_serde::encode::Error> {
    rmp_serde::encode::fee(s, name, rates)
}
#[no_mangle]
pub fn reserve(v: &mut Vec<u64>, n: usize) {
    v.try_reserve(n).unwrap()
}
#[no_mangle]
pub fn reserve2(v: &mut Vec<u8>, n: usize) {
    v.try_reserve(n).unwrap()
}
mod shared {
    #[no_mangle]
    pub fn append(v: &mut Vec<u32>, xs: &[u32]) {
        v.extend_from_slice(xs)
    }
    #[no_mangle]
    pub fn number(f: &f64) -> Result<Vec<u8>, rmp_serde::encode::Error> {
        rmp_serde::to_vec(f)
    }
    #[no_mangle]
    pub fn array(f: &(u32, u32)) -> Result<Vec<u8>, rmp_serde::encode::Error> {
        rmp_serde::to_vec(f)
    }
}
mod extra {
    #[no_mangle]
    pub fn reserve3(v: &mut Vec<u8>, n: usize) -> bool {
        v.try_reserve(n).is_ok()
    }
    #[no_mangle]
    pub fn reserve4(v: &mut Vec<u64>, n: usize) -> bool {
        v.try_reserve(n).is_ok()
    }
    #[no_mangle]
    pub fn extend(v: &mut Vec<u8>, xs: &[u8]) {
        v.extend_from_slice(xs)
    }
    #[no_mangle]
    pub fn words(xs: &[f64]) -> Result<Vec<u8>, rmp_serde::encode::Error> {
        rmp_serde::to_vec(xs)
    }
}

#[test]
fn compare_to_serde() {
    use rmp_serde::{config::BytesMode::*, Serializer};
    use serde::Serializer as _;
    let rates = (
        -0.,
        f64::from_bits(1),
        f64::INFINITY,
        f64::from_bits(0x7ff8000000000042),
    );
    for mode in [Normal, ForceIterables, ForceAll] {
        for cap in 0..=38 {
            for name in ["FeeRateMapSerde", "_ExtStrucu", "_ExtStruct"] {
                let mut actual = Serializer::new(Vec::with_capacity(cap)).with_bytes(mode);
                let mut reference = Serializer::new(Vec::with_capacity(cap)).with_bytes(mode);
                let a = rmp_serde::encode::fee(&mut actual, name, &rates);
                let b = reference.serialize_newtype_struct(name, &rates);
                assert_eq!(format!("{a:?}"), format!("{b:?}"));
                assert_eq!(a.is_err(), name == "_ExtStruct");
                let bytes = actual.into_inner();
                assert_eq!(bytes, reference.into_inner());
                if a.is_ok() {
                    assert_eq!(bytes.len(), 37);
                    assert_eq!(bytes[0], 0x94);
                    for (chunk, x) in bytes[1..]
                        .chunks_exact(9)
                        .zip([rates.0, rates.1, rates.2, rates.3])
                    {
                        assert_eq!(chunk[0], 0xcb);
                        assert_eq!(chunk[1..], x.to_be_bytes());
                    }
                } else {
                    assert!(bytes.is_empty());
                }
            }
        }
    }
}
