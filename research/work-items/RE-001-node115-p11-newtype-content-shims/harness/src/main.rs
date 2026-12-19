// Derived Deserialize for two first-party newtype structs. Fields of internally tagged enum
// variants are read through serde's buffered ContentDeserializer, which instantiates
// <T as Deserialize>::deserialize::<ContentDeserializer<E>> for each newtype.
use serde::Deserialize;
use std::hint::black_box;

#[derive(Deserialize)]
pub struct Unvalidated<T>(pub T);

#[derive(Deserialize)]
pub struct BridgeEpoch(pub u64);

#[derive(Deserialize)]
pub struct Nonce(pub u64);

#[derive(Deserialize)]
pub struct UnvalidatedKeywordToHint(pub String);

#[derive(Deserialize)]
pub struct UnvalidatedKeywordToValue(pub String);

#[derive(Deserialize)]
#[serde(tag = "type")]
pub enum Action {
    A { a: Unvalidated<u64>, b: Option<Unvalidated<u64>>, e: BridgeEpoch, n: Nonce },
    B { a: Unvalidated<u64>, e: BridgeEpoch, f: Option<BridgeEpoch>, n: Option<Nonce> },
    C { v: Vec<Unvalidated<u64>>, w: Vec<BridgeEpoch> },
    D { h: UnvalidatedKeywordToHint, v: UnvalidatedKeywordToValue, oh: Option<UnvalidatedKeywordToHint>, ov: Option<UnvalidatedKeywordToValue> },
}

fn main() {
    let input = black_box(br"{}".to_vec());
    let _ = black_box(serde_json::from_slice::<Action>(&input));
}
