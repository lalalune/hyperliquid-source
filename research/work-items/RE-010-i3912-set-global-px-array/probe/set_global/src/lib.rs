#![forbid(unsafe_code)]
//! `SetGlobalAction.pxs`: per perp a pair of optional prices, here as an array of two.
#[derive(Clone)]
pub struct DecimalString(pub String);
#[derive(Clone)]
pub struct SetGlobalOracleKindMap(pub [Option<DecimalString>; 2]);

#[inline(never)]
pub fn clone_pxs(v: &Vec<SetGlobalOracleKindMap>) -> Vec<SetGlobalOracleKindMap> {
    v.clone()
}
#[inline(never)]
pub fn none() -> Option<Vec<SetGlobalOracleKindMap>> {
    None
}
