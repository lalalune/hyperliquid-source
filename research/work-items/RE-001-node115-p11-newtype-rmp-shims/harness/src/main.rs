// Derived Deserialize for two first-party newtype structs read from MessagePack
// through &mut rmp_serde::Deserializer (struct fields, optional fields and sequences).
use serde::Deserialize;
use std::hint::black_box;

#[derive(Deserialize)]
pub struct MarginTableId(pub u64);

#[derive(Deserialize)]
pub struct UsdcRoughNtli(pub u64);

#[derive(Deserialize)]
pub struct DestinationChainId(pub u64);

#[derive(Deserialize)]
pub struct AbstractionReturns(pub Vec<u64>);

#[derive(Deserialize)]
pub struct Record {
    pub a: MarginTableId,
    pub b: Option<MarginTableId>,
    pub c: Vec<MarginTableId>,
    pub d: UsdcRoughNtli,
    pub e: Option<UsdcRoughNtli>,
    pub f: Vec<UsdcRoughNtli>,
    pub g: DestinationChainId,
    pub h: Option<DestinationChainId>,
    pub i: AbstractionReturns,
    pub j: Option<AbstractionReturns>,
}

fn main() {
    let input = black_box(vec![0x90u8]);
    let _ = black_box(rmp_serde::from_slice::<Record>(&input));
}
