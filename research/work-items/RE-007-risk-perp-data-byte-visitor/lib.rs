// SPDX-License-Identifier: MIT
use serde::Deserialize;
use std::num::{NonZeroU32, NonZeroU64};
#[derive(Deserialize, Default)]
struct Ntl(u64);
#[derive(Deserialize, Default)]
struct Sz(u64);
#[derive(Deserialize, Default)]
struct Szi(i64);
#[derive(Deserialize)]
struct Px(NonZeroU64);
#[derive(Deserialize)]
struct RawLeverage(NonZeroU32);
#[derive(Default)]
struct SideMap<T>([T; 2]);
impl<'de, T: Deserialize<'de>> Deserialize<'de> for SideMap<T> {
    #[inline(always)]
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct SideVisitor<T>(std::marker::PhantomData<T>);
        impl<'de, T: Deserialize<'de>> serde::de::Visitor<'de> for SideVisitor<T> {
            type Value = SideMap<T>;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("tuple struct SideMap")
            }
            #[inline(always)]
            fn visit_u8<E: serde::de::Error>(self, value: u8) -> Result<Self::Value, E> {
                Err(E::invalid_type(
                    serde::de::Unexpected::Unsigned(value.into()),
                    &self,
                ))
            }
            fn visit_newtype_struct<D: serde::Deserializer<'de>>(
                self,
                d: D,
            ) -> Result<Self::Value, D::Error> {
                <[T; 2]>::deserialize(d).map(SideMap)
            }
        }
        d.deserialize_newtype_struct("SideMap", SideVisitor(std::marker::PhantomData))
    }
}

#[derive(Deserialize)]
pub struct PerpData {
    #[serde(default)]
    ntls: SideMap<Ntl>,
    #[serde(default)]
    szs: SideMap<Sz>,
    #[serde(default)]
    position: Szi,
    px: Px,
    leverage: RawLeverage,
}
pub type Reader = rmp_serde::Deserializer<rmp_serde::decode::ReadRefReader<'static, [u8]>>;
#[inline(never)]
pub fn keep() {
    use serde::de::value::U8Deserializer as Byte;
    type Input = Byte<rmp_serde::decode::Error>;
    std::hint::black_box(Szi::deserialize::<Input> as fn(_) -> _);
    std::hint::black_box(Px::deserialize::<Input> as fn(_) -> _);
    std::hint::black_box(RawLeverage::deserialize::<Input> as fn(_) -> _);
    std::hint::black_box(PerpData::deserialize::<&'static mut Reader> as fn(_) -> _);
}
