use crate::wrap::*;
use serde::Serialize;

#[derive(Serialize, Default)]
pub struct Window {
    pub i: u64,
    pub r: SideMap<Sz>,
    pub s: SideMap<Px>,
    pub k: u64,
    pub n: u32,
}
