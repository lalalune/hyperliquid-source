//! RE-010 probe (MIT): serde-derived Deserialize for the TwapId newtype through rmp-serde.
use serde::Deserialize;
#[derive(Deserialize)]
pub struct TwapId(pub u64);
type D<'a> = rmp_serde::Deserializer<rmp_serde::decode::ReadRefReader<'a, [u8]>>;
#[unsafe(no_mangle)]
pub static ZZ_TWAP: fn(&'static mut D<'static>) -> Result<TwapId, rmp_serde::decode::Error> = <TwapId as Deserialize<'static>>::deserialize::<&'static mut D<'static>>;
#[derive(Deserialize)]
pub struct T1(pub std::num::NonZeroU32, pub u32, pub u32);
#[derive(Deserialize)]
pub struct S3 { pub a: T1, pub b: [u8; 20], pub c: TwapId }
#[unsafe(no_mangle)]
pub static ZZ_S3: fn(&'static mut D<'static>) -> Result<S3, rmp_serde::decode::Error> = <S3 as Deserialize<'static>>::deserialize::<&'static mut D<'static>>;
