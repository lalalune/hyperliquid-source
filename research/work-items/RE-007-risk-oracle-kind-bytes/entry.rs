// SPDX-License-Identifier: MIT
// Byte visitor probe only. Non-byte OracleKind decoding is outside this model.
use serde::de::{Deserializer, Visitor};
use serde::Deserialize;
#[derive(Deserialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "camelCase")]
pub enum SpecialRefOracleKey {
    UsdtUsdcPx,
    NativePx,
}
#[derive(Deserialize)]
pub enum ReferenceOracleKey {
    #[serde(rename = "s")]
    Special(SpecialRefOracleKey),
    #[serde(rename = "p")]
    Perp(state::exch::Perp, OracleKind),
}
pub enum OracleKind {
    Spot,
    Mark,
    ExternalPerp,
}
impl<'de> Deserialize<'de> for OracleKind {
    #[inline(always)]
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Kind;
        impl<'de> Visitor<'de> for Kind {
            type Value = OracleKind;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("enum OracleKind")
            }
            #[inline(always)]
            fn visit_u8<E: serde::de::Error>(self, b: u8) -> Result<Self::Value, E> {
                Err(E::invalid_type(
                    serde::de::Unexpected::Unsigned(b.into()),
                    &self,
                ))
            }
        }
        d.deserialize_enum("OracleKind", &["Spot", "Mark", "ExternalPerp"], Kind)
    }
}
pub struct OracleKindMap<T>([T; 3]);
impl<'de, T: Deserialize<'de>> Deserialize<'de> for OracleKindMap<T> {
    #[inline(always)]
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Map<T>(std::marker::PhantomData<T>);
        impl<'de, T: Deserialize<'de>> Visitor<'de> for Map<T> {
            type Value = OracleKindMap<T>;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("tuple struct OracleKindMap")
            }
            #[inline(always)]
            fn visit_u8<E: serde::de::Error>(self, b: u8) -> Result<Self::Value, E> {
                Err(E::invalid_type(
                    serde::de::Unexpected::Unsigned(b.into()),
                    &self,
                ))
            }
            fn visit_newtype_struct<D: Deserializer<'de>>(
                self,
                d: D,
            ) -> Result<Self::Value, D::Error> {
                <[T; 3]>::deserialize(d).map(OracleKindMap)
            }
        }
        d.deserialize_newtype_struct("OracleKindMap", Map(std::marker::PhantomData))
    }
}
type Reader = rmp_serde::Deserializer<rmp_serde::decode::ReadRefReader<'static, [u8]>>;
fn main() {
    use rmp_serde::decode::Error;
    use std::hint::black_box;
    black_box(
        <Error as serde::de::Error>::invalid_length as fn(usize, &dyn serde::de::Expected) -> _,
    );
    #[cfg(retain_custom)]
    black_box(<Error as serde::de::Error>::custom::<std::fmt::Arguments> as fn(_) -> _);
    black_box(
        state::exch::Perp::deserialize::<serde::de::value::U8Deserializer<Error>> as fn(_) -> _,
    );
    black_box(ReferenceOracleKey::deserialize::<&'static mut Reader> as fn(_) -> _);
    black_box(
        Vec::<OracleKindMap<state::oracle_hip3::OraclePx>>::deserialize::<&'static mut Reader>
            as fn(_) -> _,
    );
}
