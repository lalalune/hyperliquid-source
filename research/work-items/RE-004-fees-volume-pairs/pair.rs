// SPDX-License-Identifier: MIT
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use serde::Deserialize;

#[derive(Deserialize)]
#[serde(remote = "Self")]
pub struct Date(pub chrono::NaiveDate);
impl<'de> Deserialize<'de> for Date {
    #[inline(never)]
    fn deserialize<D: serde::Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        Self::deserialize(de)
    }
}
#[derive(Deserialize)]
pub struct ScaledAndRawVlm {
    pub scaled: u64,
    pub raw: u64,
}
#[derive(Deserialize)]
pub struct AddCrossScaledVlm {
    pub add: u64,
    pub cross: u64,
}
type D<'a> = rmp_serde::Deserializer<rmp_serde::decode::ReadRefReader<'a, [u8]>>;
type Reader<T> = fn(&'static mut D<'static>) -> Result<T, rmp_serde::decode::Error>;
#[unsafe(no_mangle)]
pub static READ_RAW: Reader<(Date, ScaledAndRawVlm)> = Deserialize::deserialize;
#[unsafe(no_mangle)]
pub static READ_ADD: Reader<(Date, AddCrossScaledVlm)> = Deserialize::deserialize;
fn main() {
    std::hint::black_box((READ_ADD, READ_RAW));
}
#[unsafe(no_mangle)]
pub static DATE_BYTE: fn(
    serde::de::value::U8Deserializer<rmp_serde::decode::Error>,
) -> Result<Date, rmp_serde::decode::Error> = <Date as Deserialize>::deserialize;

#[test]
fn byte_sequence() {
    use rmp_serde::decode::Error;
    for bytes in [&[0xc4, 0][..], &[0xc5, 0, 0], &[0xc6, 0, 0, 0, 0]] {
        let e = rmp_serde::from_slice::<(Date, AddCrossScaledVlm)>(bytes)
            .err()
            .unwrap();
        assert!(
            matches!(e,Error::Syntax(ref s) if s=="invalid length 0, expected a tuple of size 2"),
            "{e:?}"
        );
    }
    for byte in 0..=255u8 {
        let msg = format!("invalid type: integer `{byte}`, expected tuple struct Date");
        for len in 1..=3 {
            let bytes = [0xc4, len, byte, 1, 0];
            let input = &bytes[..len as usize + 2];
            let a = rmp_serde::from_slice::<(Date, AddCrossScaledVlm)>(input)
                .err()
                .unwrap();
            let b = rmp_serde::from_slice::<(Date, ScaledAndRawVlm)>(input)
                .err()
                .unwrap();
            for e in [a, b] {
                assert!(matches!(e,Error::Syntax(ref s) if s==&msg), "{e:?}");
            }
        }
    }
    // The array path is separate from bin-as-sequence.
    let input = b"\x92\xaa1970-01-01\x92\x00\x01";
    let (d, v) = rmp_serde::from_slice::<(Date, ScaledAndRawVlm)>(input).unwrap();
    assert_eq!(d.0, chrono::NaiveDate::default());
    assert_eq!((v.scaled, v.raw), (0, 1));
    assert!(rmp_serde::from_slice::<(Date, ScaledAndRawVlm)>(&input[..13]).is_err());
}

#[unsafe(no_mangle)]
pub static SIZE_ERROR: fn(usize, &dyn serde::de::Expected) -> rmp_serde::decode::Error =
    <rmp_serde::decode::Error as serde::de::Error>::invalid_length;
