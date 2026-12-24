//! Record types owned by this packet: per-user trading state, precompile reads and the JSON-RPC request.
use super::*;
use serde_json::value::RawValue;
use std::borrow::Cow;

/// A read-only precompile call and its gas budget.
#[derive(De)]
pub struct ReadPrecompileInput { pub input: spot_evm::AlloyBytes, pub gas_limit: u64 }
/// What a read-only precompile call returned.
#[derive(De)]
pub enum ReadPrecompileResult { Ok { gas_used: u64, bytes: spot_evm::AlloyBytes }, OutOfGas, Error, UnexpectedError }

/// The protocol marker of JSON-RPC 2.0.
pub struct TwoPointZero;
impl<'de> Deserialize<'de> for TwoPointZero {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = TwoPointZero;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result { f.write_str(r#"a string "2.0""#) }
            fn visit_str<E: de::Error>(self, s: &str) -> Result<TwoPointZero, E> {
                match s { "2.0" => Ok(TwoPointZero), _ => Err(de::Error::invalid_value(de::Unexpected::Str(s), &self)) }
            }
        }
        d.deserialize_str(V)
    }
}
/// Request identifier of JSON-RPC 2.0.
#[derive(De)]
#[serde(deny_unknown_fields)]
#[serde(untagged)]
pub enum Id<'a> { Null, Number(u64), #[serde(borrow)] Str(Cow<'a, str>) }
/// JSON-RPC 2.0 request in the field order of the specification's public Rust implementation.
#[derive(De)]
pub struct Request<'a> {
    pub jsonrpc: TwoPointZero, #[serde(borrow)] pub id: Id<'a>, #[serde(borrow)] pub method: Cow<'a, str>, #[serde(borrow)] pub params: Option<Cow<'a, RawValue>>,
    #[serde(skip)] pub extensions: Option<Box<std::collections::HashMap<u64, Box<dyn std::any::Any>>>>,
}
/// Reply to a request that cannot be read: only its identifier is recovered.
#[derive(De)]
pub struct InvalidRequest<'a> { #[serde(borrow)] pub id: Id<'a> }

fn both<'a, T: Deserialize<'a>>(b: &'a [u8]) { use_it::<T>(b); use_it::<Option<T>>(b); }
#[cfg(feature = "others")] pub fn run(b: &[u8]) {
    both::<trackers::UserStates>(b); both::<ReadPrecompileInput>(b); both::<ReadPrecompileResult>(b);
    #[cfg(feature = "json")] { let s = std::str::from_utf8(b).unwrap_or(""); std::hint::black_box(serde_json::from_str::<Request>(s)).ok(); std::hint::black_box(serde_json::from_str::<Option<Request>>(s)).ok(); std::hint::black_box(serde_json::from_str::<InvalidRequest>(s)).ok(); }
}
