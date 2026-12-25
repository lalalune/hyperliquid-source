//! Serde newtypes of node #115 that the registry had matched with another newtype of the same code (MIT).
//!
//! A one-field tuple struct deserializes by passing its name to `deserialize_newtype_struct`. The names are the ones that
//! #115 passes at these places; the statics keep every instance out of line.
use rmp_serde::decode::{Deserializer, Error, ReadRefReader};
use serde::de::value::U8Deserializer;
use serde::Deserialize;

#[derive(Deserialize)]
pub struct Discount(pub f64);
#[derive(Deserialize)]
pub struct ScaledVlm(pub u64);
#[derive(Deserialize)]
pub struct RawVlm(pub u64);
#[derive(Deserialize)]
pub struct NonceSetDe(pub std::collections::BTreeSet<u64>);
#[derive(Deserialize)]
pub struct FeeRateMapSerde(pub [f64; 4]);

type D = &'static mut Deserializer<ReadRefReader<'static, [u8]>>;
type U = U8Deserializer<Error>;

#[unsafe(no_mangle)]
pub static READ_DISCOUNT: fn(D) -> Result<Discount, Error> = <Discount as Deserialize<'static>>::deserialize::<D>;
#[unsafe(no_mangle)]
pub static READ_SCALED: fn(D) -> Result<ScaledVlm, Error> = <ScaledVlm as Deserialize<'static>>::deserialize::<D>;
#[unsafe(no_mangle)]
pub static READ_RAW: fn(D) -> Result<RawVlm, Error> = <RawVlm as Deserialize<'static>>::deserialize::<D>;
#[unsafe(no_mangle)]
pub static BYTE_NONCES: fn(U) -> Result<NonceSetDe, Error> = <NonceSetDe as Deserialize<'static>>::deserialize::<U>;
#[unsafe(no_mangle)]
pub static BYTE_RATES: fn(U) -> Result<FeeRateMapSerde, Error> = <FeeRateMapSerde as Deserialize<'static>>::deserialize::<U>;
