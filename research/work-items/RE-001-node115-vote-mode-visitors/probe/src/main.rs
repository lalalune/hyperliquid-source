use serde::{
    __private229::de::{Content, ContentDeserializer},
    Deserialize,
};
use std::hint::black_box;
#[derive(Debug, PartialEq)]
struct Unvalidated(u64);
struct Unsigned;
#[inline(never)]
fn wrapped<'de, D: serde::Deserializer<'de>>(
    d: D,
    name: &'static str,
) -> Result<Unvalidated, D::Error> {
    d.deserialize_newtype_struct(name, Unsigned)
}
impl<'de> serde::de::Visitor<'de> for Unsigned {
    type Value = Unvalidated;
    fn expecting(&self, fmt: &mut std::fmt::Formatter) -> std::fmt::Result {
        fmt.write_str("tuple struct Unvalidated")
    }
    #[inline(always)]
    fn visit_newtype_struct<D: serde::Deserializer<'de>>(
        self,
        d: D,
    ) -> Result<Self::Value, D::Error> {
        u64::deserialize(d).map(Unvalidated)
    }
}
impl<'de> Deserialize<'de> for Unvalidated {
    #[inline(always)]
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        wrapped(d, "Unvalidated")
    }
}
#[derive(Deserialize, Debug, PartialEq)]
#[serde(rename_all = "lowercase")]
enum Mode {
    E,
    N,
    T,
    M(Unvalidated),
}
fn main() {
    black_box(wrapped::<ContentDeserializer<rmp_serde::decode::Error>> as *const ());
    black_box(wrapped::<ContentDeserializer<serde_json::Error>> as *const ());
    let _ = black_box(Mode::deserialize(ContentDeserializer::<
        rmp_serde::decode::Error,
    >::new(black_box(Content::Unit))));
    let _ = black_box(Mode::deserialize(
        ContentDeserializer::<serde_json::Error>::new(black_box(Content::Unit)),
    ));
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::de::Error;
    fn cases<E: Error>() {
        use Content::*;
        let decode = |c| Mode::deserialize(ContentDeserializer::<E>::new(c));
        for (i, tag) in ["e", "n", "t"].into_iter().enumerate() {
            let unit = || [Mode::E, Mode::N, Mode::T].into_iter().nth(i).unwrap();
            assert_eq!(decode(Str(tag)).unwrap(), unit());
            for payload in [Unit, Map(vec![])] {
                assert_eq!(decode(Map(vec![(Str(tag), payload)])).unwrap(), unit());
            }
            assert!(decode(Map(vec![(Str(tag), U64(0))])).is_err());
        }
        for value in [0, 1, u64::MAX] {
            for payload in [U64(value), Newtype(Box::new(U64(value)))] {
                assert_eq!(
                    decode(Map(vec![(Str("m"), payload)])).unwrap(),
                    Mode::M(Unvalidated(value))
                );
            }
        }
        assert!(decode(Map(vec![(Str("m"), I64(-1))])).is_err());
        assert!(decode(Str("m")).is_err());
        assert!(decode(Str("M")).is_err());
        assert!(decode(Map(vec![])).is_err());
        assert!(decode(Map(vec![(Str("e"), Unit), (Str("t"), Unit)])).is_err());
    }
    #[test]
    fn buffered() {
        cases::<rmp_serde::decode::Error>();
        cases::<serde_json::Error>();
    }
}
