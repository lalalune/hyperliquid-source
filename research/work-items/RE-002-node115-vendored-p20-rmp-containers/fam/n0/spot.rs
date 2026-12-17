use crate::wrap::*;
use serde::Serialize;

#[derive(Serialize, Default)]
pub struct Pair {
    pub tokens: SideMap<Token>,
    pub name: String,
    pub index: u64,
}
