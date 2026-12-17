//! RE-010 probe (MIT): serde-derived Deserialize for the TwapId newtype through rmp-serde.
use serde::Deserialize;
#[derive(Deserialize)]
pub struct TwapId(pub u64);
type D<'a> = rmp_serde::Deserializer<rmp_serde::decode::ReadRefReader<'a, [u8]>>;
#[unsafe(no_mangle)]
pub static ZZ_TWAP: fn(&'static mut D<'static>) -> Result<TwapId, rmp_serde::decode::Error> = <TwapId as Deserialize<'static>>::deserialize::<&'static mut D<'static>>;
